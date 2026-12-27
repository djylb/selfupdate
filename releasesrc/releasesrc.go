// Package releasesrc finds release files on a release site, its checksum
// files and its mirrors, and fetches them for [selfupdate].
//
// A [Source] is made by [Release], for the latest or a fixed release of a repository,
// or by [Direct], for URL templates of a file and of its checksum file. It
// serves two kinds of trust:
//
//   - as a [selfupdate.Source] it provides a signed manifest published as a
//     release file, and the artifacts it lists; everything is checked
//     against the manifest's signatures, so the source need not be trusted.
//     Use a signed manifest at a fixed address for a product release index;
//   - [Source.Pull] fetches files pinned only by the SHA-256 digests the
//     publisher posts next to them, with [selfupdate.DownloadOptions]
//     DigestOnly. This is weaker than a signed manifest: whoever can change
//     the release site or a mirror can change both a file and its digest,
//     and nothing stops an older release from being served again.
//
// The release API uses a REST format: GET
// {API}/repos/{owner}/{name}/releases/latest or /releases/tags/{tag}
// answers with "tag_name" and "assets", each with "name", "size" and a
// "sha256:<hex>" "digest". Files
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
	"path"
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

// FieldError identifies an invalid configuration field and its cause.
// It matches [ErrInvalid] through errors.Is.
type FieldError struct {
	Err   error
	Field string
}

func (e *FieldError) Error() string {
	return fmt.Sprintf("%s: %s: %v", ErrInvalid, e.Field, e.Err)
}

func (e *FieldError) Unwrap() error { return e.Err }

// Is reports whether target is [ErrInvalid].
func (e *FieldError) Is(target error) bool { return target == ErrInvalid }

const (
	httpsScheme     = "https"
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
	// API is the base of the release API; empty selects the default
	// release API.
	API string
	// Download is the base of the download site; empty selects the
	// default download site.
	Download string
	// Mirrors lists mirror URL templates, tried in order after the
	// download site. {repo} stands for owner/name and {file} for the file
	// name. With Tag set, {tag} stands for the escaped tag; use a
	// tag-pinned mirror when specifying your own templates. The checksum
	// URL is the file URL with ".sha256sum" appended. Nil uses the default
	// mirrors; an empty, non-nil slice disables fallback.
	Mirrors []string
	// Tag selects a fixed release. The empty string selects the latest.
	Tag string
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

// ArtifactSource describes the candidate passed to Config.OnArtifactURL.
type ArtifactSource struct {
	// Mirror is the configured mirror template, or empty for the primary
	// candidate of either a Release or a Direct source.
	Mirror string
	// Tag is the fixed or resolved release tag, when known.
	Tag string
}

// Config holds what both kinds of source share.
type Config struct {
	// Client downloads artifacts. It is required.
	Client *http.Client
	// TrustClient fetches release metadata, signed manifests and checksum
	// files over verified HTTPS, even when Client uses different settings.
	// A supplied client may set roots, timeouts and redirect policy. Its
	// transport must be nil or a *http.Transport that uses standard TLS and
	// verifies the requested host.
	//
	// When nil, the trust client derives from Client so that an outbound
	// policy on Client also applies to trust requests. If Client's transport
	// is a *http.Transport, its clone keeps DialContext, Proxy, timeouts and
	// the TLS roots, and Client.Timeout carries over; certificate
	// verification is always on, even when Client skips it. Cookies and
	// Client's redirect policy do not carry over. A Client transport that
	// cannot be cloned safely (not a *http.Transport, or one with DialTLS,
	// DialTLSContext, TLSNextProto, cleartext HTTP/2 or a ServerName
	// override) is an error: set TrustClient. A Client without a transport
	// yields the standard system certificate roots and default dialer.
	TrustClient *http.Client
	// PlainChecksum lets a [Direct] source read its checksum file over http
	// when Templates.SHA256 is an http URL, with Client. Such a checksum only
	// detects damage. Without it an http checksum URL is refused. Manifests
	// and release metadata always need HTTPS.
	PlainChecksum bool
	// OnArtifactURL may replace each candidate URL in Open and Pull.
	// Return the original URL to keep it, or an error to reject that
	// candidate. Metadata and checksum URLs are independent of the hook.
	// Concurrent use of the Source requires a concurrency-safe hook.
	OnArtifactURL func(source ArtifactSource, rawURL string) (string, error)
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
	client, trustClient   *http.Client
	rewrite               func(ArtifactSource, string) (string, error)
	manifest, repo        string
	api, download, tag    string // Release
	file, sum             string // Direct
	mirrors               []string
	metaLimit, checkLimit int64
	plain                 bool // http checksums of a Direct source
}

// Release returns a source for the repository repo, written owner/name.
// Endpoints.Tag selects a fixed release.
func Release(repo string, e Endpoints, c Config) (*Source, error) {
	s, err := newSource(c)
	if err != nil {
		return nil, err
	}
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || !validName(owner) || !validName(name) {
		return nil, fmt.Errorf("%w: repository %q", ErrInvalid, repo)
	}
	if e.Tag == "." || e.Tag == ".." || strings.ContainsAny(e.Tag, "\\\r\n\x00") {
		return nil, &FieldError{Field: "Tag", Err: fmt.Errorf("invalid release tag %q", e.Tag)}
	}
	s.tag = e.Tag
	s.repo = url.PathEscape(owner) + "/" + url.PathEscape(name)
	s.api = strings.TrimRight(cmp.Or(e.API, defaultAPI), "/")
	s.download = strings.TrimRight(cmp.Or(e.Download, defaultDownload), "/")
	s.mirrors = e.Mirrors
	if s.mirrors == nil {
		s.mirrors = defaultMirrors
	}
	s.mirrors = append([]string(nil), s.mirrors...)
	if e.Mirrors == nil && s.tag != "" {
		for i, m := range s.mirrors {
			s.mirrors[i] = strings.Replace(m, "@release/", "@{tag}/", 1)
		}
	}
	for _, base := range []string{s.api, s.download} {
		if err := checkURL(base, true); err != nil {
			return nil, err
		}
	}
	for _, m := range s.mirrors {
		if !strings.Contains(m, "{file}") {
			return nil, fmt.Errorf("%w: mirror %q without {file}", ErrInvalid, m)
		}
		if strings.Contains(m, "{tag}") && s.tag == "" {
			return nil, fmt.Errorf("%w: mirror %q needs a fixed tag", ErrInvalid, m)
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
	trusted, err := newTrustClient(c.TrustClient, c.Client)
	if err != nil {
		return nil, err
	}
	return &Source{
		client:      c.Client,
		trustClient: trusted,
		rewrite:     c.OnArtifactURL,
		manifest:    cmp.Or(c.Manifest, defaultManifest),
		metaLimit:   cmp.Or(c.MetadataLimit, defaultMetadataLimit),
		checkLimit:  cmp.Or(c.ChecksumLimit, defaultChecksumLimit),
		plain:       c.PlainChecksum,
	}, nil
}

// Fetch implements [selfupdate.Source]. It returns the signed manifest
// from the selected release's download site or mirrors, or from the File
// template of a Direct source.
func (s *Source) Fetch(ctx context.Context) ([]byte, error) {
	var errs []error
	for _, c := range s.fileURLs(s.manifest, "") {
		b, err := s.get(ctx, c.url, s.metaLimit)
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

// Open implements [selfupdate.Source]. A plain file name is looked up at
// the selected release's download site and then its mirrors, or via the
// File template of a Direct source. An absolute URL is tried first, then
// the release mirrors in order, using its final path segment when it is a
// file name. Direct has no mirror fallbacks.
func (s *Source) Open(ctx context.Context, a selfupdate.Artifact, offset int64) (io.ReadCloser, int64, error) {
	candidates, err := s.artifactCandidates(a.URL)
	if err != nil {
		return nil, 0, err
	}
	var errs []error
	for _, c := range candidates {
		u, err := s.artifactURL(c)
		if err == nil {
			a.URL = u
			var r io.ReadCloser
			var start int64
			r, start, err = s.http(u).Open(ctx, a, offset)
			if err == nil {
				return r, start, nil
			}
		}
		errs = append(errs, fmt.Errorf("releasesrc: %s: %w", c.url, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, 0, errors.Join(errs...)
}

// ArtifactURLs returns the ordered candidate URLs before OnArtifactURL runs.
func (s *Source) ArtifactURLs(a selfupdate.Artifact) []string {
	candidates, _ := s.artifactCandidates(a.URL)
	urls := make([]string, 0, len(candidates))
	for _, c := range candidates {
		urls = append(urls, c.url)
	}
	return urls
}

func (s *Source) artifactCandidates(ref string) ([]candidate, error) {
	switch u, err := url.Parse(ref); {
	case err == nil && (u.Scheme == "http" || u.Scheme == httpsScheme) && u.Host != "":
		file, _ := url.PathUnescape(path.Base(u.EscapedPath()))
		if strings.HasSuffix(u.EscapedPath(), "/") || !validName(file) {
			file = ""
		}
		return s.fileURLs(file, ref), nil
	case validName(ref) && err == nil && u.Scheme == "" && u.Host == "":
		return s.fileURLs(ref, ""), nil
	default:
		return nil, fmt.Errorf("releasesrc: %w: artifact URL %q is neither a file name nor an HTTP(S) URL", selfupdate.ErrMalformedManifest, ref)
	}
}

// fileURLs locates a file without reading release metadata. When primary is
// supplied, it takes the place of the release download site.
func (s *Source) fileURLs(file, primary string) []candidate {
	var out []candidate
	if primary != "" {
		out = append(out, candidate{url: primary, version: s.tag})
	}
	if file == "" {
		return out
	}
	if s.repo == "" {
		if primary == "" {
			out = append(out, candidate{url: expand(s.file, file)})
		}
		return out
	}
	if primary == "" {
		out = append(out, candidate{url: s.downloadURL(file, s.tag), version: s.tag})
	}
	for _, m := range s.mirrors {
		out = append(out, candidate{url: s.mirror(m, file), mirror: m, version: s.tag})
	}
	return out
}

func (s *Source) downloadURL(file, tag string) string {
	base := s.download + "/" + s.repo + "/releases/"
	if tag == "" {
		return base + "latest/download/" + url.PathEscape(file)
	}
	return base + "download/" + url.PathEscape(tag) + "/" + url.PathEscape(file)
}

func (s *Source) mirror(template, file string) string {
	template = strings.ReplaceAll(template, "{repo}", s.repo)
	template = replaceToken(template, "{tag}", s.tag)
	return expand(template, file)
}

func (s *Source) artifactURL(c candidate) (string, error) {
	if s.rewrite == nil {
		return c.url, nil
	}
	rawURL, err := s.rewrite(ArtifactSource{Mirror: c.mirror, Tag: c.version}, c.url)
	if err != nil {
		return c.url, err
	}
	return rawURL, checkURL(rawURL, false)
}

// http returns an [selfupdate.HTTPSource] for an artifact URL.
func (s *Source) http(u string) *selfupdate.HTTPSource {
	return &selfupdate.HTTPSource{Client: s.client, URL: u}
}

// get reads trusted metadata, at most limit bytes.
func (s *Source) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	return fetch(ctx, s.trustClient, u, limit)
}

func fetch(ctx context.Context, client *http.Client, u string, limit int64) ([]byte, error) {
	src := selfupdate.HTTPSource{Client: client, URL: u, MaxSize: limit}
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

// release reads the selected release from the release API.
func (s *Source) release(ctx context.Context) (*release, error) {
	base := s.api + "/repos/" + s.repo + "/releases/"
	endpoint := base + "latest"
	if s.tag != "" {
		endpoint = base + "tags/" + url.PathEscape(s.tag)
	}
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
	if s.tag != "" && meta.Tag != s.tag {
		return nil, fmt.Errorf("%w: %s: requested release tag %q, received %q", ErrMetadata, endpoint, s.tag, meta.Tag)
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
	client := s.trustClient
	if s.plain && s.sum != "" && strings.HasPrefix(strings.ToLower(u), "http://") {
		client = s.client
	}
	b, err := fetch(ctx, client, u, s.checkLimit)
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
	return replaceToken(template, "{file}", name)
}

func replaceToken(template, token, value string) string {
	location, query, ok := strings.Cut(template, "?")
	location = strings.ReplaceAll(location, token, url.PathEscape(value))
	if ok {
		return location + "?" + strings.ReplaceAll(query, token, url.QueryEscape(value))
	}
	return location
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
	if u.Hostname() == "" || (u.Scheme != httpsScheme && u.Scheme != "http") || u.Fragment != "" {
		return fmt.Errorf("%w: %q is not an absolute HTTP(S) URL without a fragment", ErrInvalid, raw)
	}
	if base && (u.ForceQuery || u.RawQuery != "") {
		return fmt.Errorf("%w: endpoint base %q cannot contain a query", ErrInvalid, raw)
	}
	return nil
}
