// Package releasesrc finds release files on a release site, its checksum
// files and its mirrors, and fetches them for [selfupdate].
//
// A [Source] is made by [Release], for the latest release of a repository,
// or by [Direct], for URL templates of a file and of its checksum file. It
// serves two kinds of trust:
//
//   - as a [selfupdate.Source] it provides a signed manifest published as a
//     release file, and the artifacts it lists; everything is checked
//     against the manifest's signatures, so the source need not be trusted;
//   - [Source.Pull] fetches files pinned only by the SHA-256 digests the
//     publisher posts next to them, with [selfupdate.DownloadOptions]
//     DigestOnly. This is weaker than a signed manifest: whoever can change
//     the release site or a mirror can change both a file and its digest,
//     and nothing stops an older release from being served again.
//
// The release API is the GitHub REST format: GET
// {API}/repos/{owner}/{name}/releases/latest answers with "tag_name" and
// "assets", each with "name", "size" and a "sha256:<hex>" "digest". Files
// are downloaded from {Download}/{owner}/{name}/releases/download/{tag}/{file}.
// Downloads use the resumption, size bound and digest checks of
// [selfupdate.DownloadTo].
package releasesrc

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/djylb/selfupdate"
)

// Errors of this package. Transport and verification failures use the
// errors of [selfupdate], such as [selfupdate.ErrHTTPStatus],
// [selfupdate.ErrTooLarge] and [selfupdate.ErrDigestMismatch]; context
// errors keep their causes. All can be classified with errors.Is, also when
// several candidates failed.
var (
	ErrInvalid  = errors.New("releasesrc: invalid configuration")
	ErrMetadata = errors.New("releasesrc: invalid published metadata")
)

const (
	defaultAPI      = "https://api.github.com"
	defaultDownload = "https://github.com"
	defaultManifest = "manifest.json"
	checksumSuffix  = ".sha256sum"

	defaultFileLimit     int64 = 64 << 20
	defaultMetadataLimit int64 = 4 << 20
	defaultChecksumLimit int64 = 4 << 10
)

// defaultMirrors are the mirror templates nil [Endpoints.Mirrors] selects.
var defaultMirrors = []string{
	"https://cdn.jsdelivr.net/gh/{repo}@release/{file}",
	"https://fastly.jsdelivr.net/gh/{repo}@release/{file}",
}

// Endpoints locates the release site of a [Release] source.
type Endpoints struct {
	// API is the base of the release API; empty means
	// "https://api.github.com".
	API string
	// Download is the base of the download site; empty means
	// "https://github.com".
	Download string
	// Mirrors lists mirror URL templates, tried in order after the
	// download site. {repo} stands for owner/name and {file} for the file
	// name. A mirror's checksum file is the mirrored file's URL with
	// ".sha256sum" appended. Nil means
	// "https://cdn.jsdelivr.net/gh/{repo}@release/{file}" and
	// "https://fastly.jsdelivr.net/gh/{repo}@release/{file}"; an empty,
	// non-nil slice means no mirrors.
	Mirrors []string
}

// Templates are the URL templates of a [Direct] source. In both, {file}
// stands for the escaped file name.
type Templates struct {
	// File locates a file.
	File string
	// SHA256 locates its checksum file: a hex SHA-256, optionally
	// followed by blanks and the file name, on one line.
	SHA256 string
}

// Config holds what both kinds of source share.
type Config struct {
	// Client sends every request; it is required. Its transport,
	// redirect policy and timeouts apply to all of them.
	Client *http.Client
	// Manifest is the file name of the signed manifest [Source.Fetch]
	// returns; empty means "manifest.json".
	Manifest string
	// MetadataLimit bounds release metadata and the manifest in bytes;
	// zero means 4 MiB.
	MetadataLimit int64
	// ChecksumLimit bounds a checksum file in bytes; zero means 4 KiB.
	ChecksumLimit int64
}

// Source is a release source; see the package documentation. It is
// immutable and safe for concurrent use.
type Source struct {
	client                *http.Client
	manifest, repo        string
	api, download         string // Release
	file, sum             string // Direct
	mirrors               []string
	metaLimit, checkLimit int64
}

// Release returns a source for the latest release of the repository repo,
// written owner/name.
func Release(repo string, e Endpoints, c Config) (*Source, error) {
	s, err := newSource(c)
	if err != nil {
		return nil, err
	}
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || !validName(owner) || !validName(name) {
		return nil, fmt.Errorf("%w: repository %q", ErrInvalid, repo)
	}
	s.repo = url.PathEscape(owner) + "/" + url.PathEscape(name)
	s.api = strings.TrimRight(cmp.Or(e.API, defaultAPI), "/")
	s.download = strings.TrimRight(cmp.Or(e.Download, defaultDownload), "/")
	s.mirrors = e.Mirrors
	if s.mirrors == nil {
		s.mirrors = defaultMirrors
	}
	s.mirrors = append([]string(nil), s.mirrors...)
	for _, base := range []string{s.api, s.download} {
		if err := checkURL(base, true); err != nil {
			return nil, err
		}
	}
	for _, m := range s.mirrors {
		if !strings.Contains(m, "{file}") {
			return nil, fmt.Errorf("%w: mirror %q without {file}", ErrInvalid, m)
		}
		if err := checkURL(s.mirror(m, "f"), false); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Direct returns a source for the files t locates.
func Direct(t Templates, c Config) (*Source, error) {
	s, err := newSource(c)
	if err != nil {
		return nil, err
	}
	for _, raw := range []string{t.File, t.SHA256} {
		if !strings.Contains(raw, "{file}") {
			return nil, fmt.Errorf("%w: URL template %q without {file}", ErrInvalid, raw)
		}
		if err := checkURL(expand(raw, "f"), false); err != nil {
			return nil, err
		}
	}
	s.file, s.sum = t.File, t.SHA256
	return s, nil
}

func newSource(c Config) (*Source, error) {
	switch {
	case c.Client == nil:
		return nil, fmt.Errorf("%w: no HTTP client", ErrInvalid)
	case c.MetadataLimit < 0, c.ChecksumLimit < 0:
		return nil, fmt.Errorf("%w: negative response limit", ErrInvalid)
	case c.Manifest != "" && !validName(c.Manifest):
		return nil, fmt.Errorf("%w: manifest name %q", ErrInvalid, c.Manifest)
	}
	return &Source{
		client:     c.Client,
		manifest:   cmp.Or(c.Manifest, defaultManifest),
		metaLimit:  cmp.Or(c.MetadataLimit, defaultMetadataLimit),
		checkLimit: cmp.Or(c.ChecksumLimit, defaultChecksumLimit),
	}, nil
}

// Fetch implements [selfupdate.Source]: it returns the manifest file of the
// latest release, from the download site or else a mirror, or of the
// File template.
func (s *Source) Fetch(ctx context.Context) ([]byte, error) {
	var errs []error
	for _, u := range s.latest(s.manifest) {
		b, err := s.get(ctx, u, s.metaLimit)
		if err == nil {
			return b, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// Open implements [selfupdate.Source]. An artifact URL that is a plain file
// name is a file of the latest release, tried on the download site and
// then the mirrors, or a file of the File template; an absolute http or
// https URL is used as it is.
func (s *Source) Open(ctx context.Context, a selfupdate.Artifact, offset int64) (io.ReadCloser, int64, error) {
	var urls []string
	switch u, err := url.Parse(a.URL); {
	case err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "":
		urls = []string{a.URL}
	case validName(a.URL) && err == nil && u.Scheme == "" && u.Host == "":
		urls = s.latest(a.URL)
	default:
		return nil, 0, fmt.Errorf("%w: artifact url %q is neither a file name nor an http(s) URL", selfupdate.ErrMalformedManifest, a.URL)
	}
	var errs []error
	for _, u := range urls {
		r, start, err := s.http(u).Open(ctx, a, offset)
		if err == nil {
			return r, start, nil
		}
		errs = append(errs, fmt.Errorf("releasesrc: %s: %w", u, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, 0, errors.Join(errs...)
}

// latest returns the URLs of file in the latest release without asking the
// release API, or the File URL of a Direct source.
func (s *Source) latest(file string) []string {
	if s.repo == "" {
		return []string{expand(s.file, file)}
	}
	out := []string{s.download + "/" + s.repo + "/releases/latest/download/" + url.PathEscape(file)}
	for _, m := range s.mirrors {
		out = append(out, s.mirror(m, file))
	}
	return out
}

func (s *Source) mirror(template, file string) string {
	return strings.ReplaceAll(expand(template, file), "{repo}", s.repo)
}

// http returns an [selfupdate.HTTPSource] for the single URL u.
func (s *Source) http(u string) *selfupdate.HTTPSource {
	return &selfupdate.HTTPSource{Client: s.client, URL: u}
}

// get reads u, at most limit bytes.
func (s *Source) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	src := s.http(u)
	src.MaxSize = limit
	b, err := src.Fetch(ctx)
	if err != nil {
		return nil, fmt.Errorf("releasesrc: %s: %w", u, err)
	}
	return b, nil
}

type releaseAsset struct {
	Size   *int64 `json:"size"`
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type release struct {
	assets map[string]releaseAsset
	tag    string
}

// release reads the latest release from the release API.
func (s *Source) release(ctx context.Context) (*release, error) {
	endpoint := s.api + "/repos/" + s.repo + "/releases/latest"
	body, err := s.get(ctx, endpoint, s.metaLimit)
	if err != nil {
		return nil, err
	}
	var meta struct {
		Tag    string         `json:"tag_name"`
		Assets []releaseAsset `json:"assets"`
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrMetadata, endpoint, err)
	}
	if meta.Tag == "" || meta.Tag == "." || meta.Tag == ".." {
		return nil, fmt.Errorf("%w: %s: invalid release tag", ErrMetadata, endpoint)
	}
	r := &release{tag: meta.Tag, assets: make(map[string]releaseAsset, len(meta.Assets))}
	for _, a := range meta.Assets {
		if _, duplicate := r.assets[a.Name]; duplicate {
			// This asset is ambiguous. Other assets remain usable.
			a.Digest = ""
		}
		r.assets[a.Name] = a
	}
	return r, nil
}

// checksum reads the checksum file at u.
func (s *Source) checksum(ctx context.Context, u string) (string, error) {
	b, err := s.get(ctx, u, s.checkLimit)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(b))
	sum, _, _ := strings.Cut(line, " ")
	sum, _, _ = strings.Cut(sum, "\t")
	if strings.ContainsAny(line, "\r\n") || !validDigest(sum) {
		return "", fmt.Errorf("%w: %s: malformed SHA-256 checksum", ErrMetadata, u)
	}
	return strings.ToLower(sum), nil
}

func expand(template, name string) string {
	path, query, ok := strings.Cut(template, "?")
	path = strings.ReplaceAll(path, "{file}", url.PathEscape(name))
	if ok {
		return path + "?" + strings.ReplaceAll(query, "{file}", url.QueryEscape(name))
	}
	return path
}

func validName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\r\n\x00")
}

func validDigest(sum string) bool {
	if len(sum) != 64 {
		return false
	}
	_, err := hex.DecodeString(sum)
	return err == nil
}

func checkURL(raw string, base bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Fragment != "" {
		return fmt.Errorf("%w: %q is not an absolute HTTP(S) URL without a fragment", ErrInvalid, raw)
	}
	if base && (u.ForceQuery || u.RawQuery != "") {
		return fmt.Errorf("%w: endpoint base %q cannot contain a query", ErrInvalid, raw)
	}
	return nil
}
