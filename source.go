package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrHTTPStatus reports an unexpected HTTP response status.
var ErrHTTPStatus = errors.New("selfupdate: unexpected HTTP status")

// Source is where the releases of a product come from: the signed
// manifest and the artifacts it lists. Implement it to fetch them any way
// you like (an API, object storage, a peer, removable media); everything a
// Source returns is verified against the signed manifest, so a Source need
// not be trusted. [HTTPSource] and [DirSource] cover the common cases.
type Source interface {
	// Fetch returns the signed manifest document, as produced by
	// [SignManifest]. Resolvers call Fetch concurrently across sources
	// by default and join every call. Honor cancellation and bound blocking I/O.
	Fetch(ctx context.Context) ([]byte, error)
	// Open returns the content of the artifact a, as listed in the
	// manifest, from byte offset on. offset is zero or a resumption point
	// below a.Size (below the size bound for an artifact of [UnknownSize]).
	// A source that cannot start there returns the content
	// from the beginning; start reports where r begins: offset or zero.
	// The caller closes r.
	Open(ctx context.Context, a Artifact, offset int64) (r io.ReadCloser, start int64, err error)
}

// HTTPSource fetches a manifest from a fixed URL, and the artifacts from
// the URLs it lists, such as a manifest.json placed in a static directory
// next to the artifacts it lists by relative URL. Artifact URLs must be
// http or https.
type HTTPSource struct {
	// Client sends the requests; nil means [http.DefaultClient].
	Client *http.Client
	// URL locates the manifest.
	URL string
	// Base resolves relative artifact URLs; empty means URL.
	Base string
	// MaxSize bounds the manifest size. Zero means 1 MiB.
	MaxSize int64
}

func (s *HTTPSource) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return http.DefaultClient
}

// Fetch implements [Source].
func (s *HTTPSource) Fetch(ctx context.Context) ([]byte, error) {
	limit := s.MaxSize
	if limit <= 0 {
		limit = 1 << 20
	}
	resp, err := s.get(ctx, s.URL, "")
	if err != nil {
		return nil, err
	}
	defer closeQuietly(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s from %s", ErrHTTPStatus, resp.Status, resp.Request.URL.Redacted())
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("%w: response of %d bytes, limit %d", ErrTooLarge, resp.ContentLength, limit)
	}
	return readLimited(ctx, resp.Body, limit)
}

// probeSize allows one extra byte to detect oversized input without
// overflowing when the caller already uses the largest possible limit.
func probeSize(limit int64) int64 {
	return min(limit, math.MaxInt64-1) + 1
}

func readLimited(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(downloadInput(ctx, r, probeSize(limit)))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: response larger than %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}

// Open implements [Source]. A resumption uses a Range request; a server
// that ignores it or answers with another range makes the download start
// over.
func (s *HTTPSource) Open(ctx context.Context, a Artifact, offset int64) (io.ReadCloser, int64, error) {
	loc, err := s.resolve(a.URL)
	if err != nil {
		return nil, 0, err
	}
	rng := ""
	if offset > 0 {
		rng = "bytes=" + strconv.FormatInt(offset, 10) + "-"
	}
	resp, err := s.get(ctx, loc, rng)
	if err != nil {
		return nil, 0, err
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		return resp.Body, 0, nil
	case offset > 0 && resp.StatusCode == http.StatusPartialContent && rangeStart(resp.Header.Get("Content-Range")) == offset:
		return resp.Body, offset, nil
	case offset > 0 && (resp.StatusCode == http.StatusPartialContent || resp.StatusCode == http.StatusRequestedRangeNotSatisfiable):
		closeQuietly(resp.Body)
		return s.Open(ctx, a, 0)
	}
	closeQuietly(resp.Body)
	return nil, 0, fmt.Errorf("%w: %s from %s", ErrHTTPStatus, resp.Status, resp.Request.URL.Redacted())
}

func (s *HTTPSource) resolve(ref string) (string, error) {
	r, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("%w: artifact url: %w", ErrMalformedManifest, err)
	}
	base := s.Base
	if base == "" {
		base = s.URL
	}
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	r = b.ResolveReference(r)
	if r.Scheme != "http" && r.Scheme != "https" {
		return "", fmt.Errorf("%w: artifact url %q is not http or https", ErrMalformedManifest, r.Redacted())
	}
	return r.String(), nil
}

func (s *HTTPSource) get(ctx context.Context, loc, rng string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
	if err != nil {
		return nil, err
	}
	if rng != "" {
		req.Header.Set("Range", rng)
	}
	return s.client().Do(req)
}

// rangeStart parses the first byte position of "bytes start-end/total".
func rangeStart(s string) int64 {
	rest, ok := strings.CutPrefix(s, "bytes ")
	if !ok {
		return -1
	}
	start, _, ok := strings.Cut(rest, "-")
	if !ok {
		return -1
	}
	n, err := strconv.ParseInt(start, 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// DirSource reads a manifest and its artifacts from a local directory,
// such as a mounted USB drive or a synced folder, for offline and
// air-gapped updates. Artifact URLs must be relative slash-separated
// paths below Dir; they are checked with [filepath.Localize] and opened
// with [os.Root], so they cannot reach outside it.
type DirSource struct {
	// Dir is the directory holding the manifest and the artifacts.
	Dir string
	// Manifest is the manifest's path below Dir; empty means
	// "manifest.json".
	Manifest string
	// MaxSize bounds the manifest size. Zero means 1 MiB.
	MaxSize int64
}

// Fetch implements [Source].
func (s *DirSource) Fetch(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name := s.Manifest
	if name == "" {
		name = "manifest.json"
	}
	f, err := s.open(name)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(f)
	limit := s.MaxSize
	if limit <= 0 {
		limit = 1 << 20
	}
	return readLimited(ctx, f, limit)
}

// Open implements [Source].
func (s *DirSource) Open(ctx context.Context, a Artifact, offset int64) (io.ReadCloser, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Scheme != "" || u.Host != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, 0, fmt.Errorf("%w: artifact url %q is not a relative path", ErrMalformedManifest, a.URL)
	}
	f, err := s.open(u.Path)
	if err != nil {
		return nil, 0, err
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		closeQuietly(f)
		return nil, 0, err
	}
	return f, offset, nil
}

func (s *DirSource) open(name string) (*os.File, error) {
	local, err := filepath.Localize(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %q: %w", ErrMalformedManifest, name, err)
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(root)
	return root.OpenFile(local, os.O_RDONLY|largeFile, 0)
}

// ArtifactURLs returns the absolute URL HTTPSource uses to open a.
func (s *HTTPSource) ArtifactURLs(a Artifact) []string {
	loc, err := s.resolve(a.URL)
	if err != nil {
		return nil
	}
	return []string{loc}
}

// Source returns the mirror as a source of its artifact. It has no manifest.
// A nil client means [http.DefaultClient].
func (m Mirror) Source(client *http.Client) Source { return &mirrorSource{client: client, mirror: m} }

type mirrorSource struct {
	client *http.Client
	mirror Mirror
}

func (*mirrorSource) Fetch(context.Context) ([]byte, error) { return nil, errors.ErrUnsupported }

// ArtifactURLs lists no URL for a split artifact: none returns the whole file.
func (s *mirrorSource) ArtifactURLs(_ Artifact) []string {
	if s.mirror.PartSize > 0 {
		return nil
	}
	return []string{s.mirror.URL}
}

func (s *mirrorSource) Open(ctx context.Context, a Artifact, offset int64) (io.ReadCloser, int64, error) {
	if s.mirror.PartSize <= 0 {
		return s.open(ctx, a, 0, offset)
	}
	if a.Size < 0 {
		return nil, 0, fmt.Errorf("%w: split artifact of unknown size", ErrInvalid)
	}
	r := &partReader{offset: offset, part: s.mirror.PartSize, size: a.Size, open: func(i, offset int64) (io.ReadCloser, int64, error) {
		return s.open(ctx, a, i, offset)
	}}
	if err := r.next(); err != nil {
		return nil, 0, err
	}
	return r, offset, nil
}

func (s *mirrorSource) open(ctx context.Context, a Artifact, i, offset int64) (io.ReadCloser, int64, error) {
	a.URL = s.mirror.file(i)
	return (&HTTPSource{Client: s.client}).Open(ctx, a, offset)
}

// partReader reads the parts of a split file as one stream. Each part is
// requested when the one before it ends.
type partReader struct {
	open func(i, offset int64) (r io.ReadCloser, start int64, err error)
	body io.ReadCloser
	// offset is the position in the whole file, left what is still to come
	// from body.
	offset, left, part, size int64
	closed                   bool
}

func (r *partReader) next() error {
	i, at := r.offset/r.part, r.offset%r.part
	body, start, err := r.open(i, at)
	if err != nil {
		return err
	}
	// A server without ranges sends the part from its beginning.
	if _, err = io.CopyN(io.Discard, body, at-start); err != nil {
		closeQuietly(body)
		return fmt.Errorf("selfupdate: part %d: %w", i+1, noEOF(err))
	}
	r.body, r.left = body, min(r.part, r.size-i*r.part)-at
	return nil
}

func (r *partReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, fs.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if r.left == 0 {
		if r.offset >= r.size {
			return 0, io.EOF
		}
		closeQuietly(r.body)
		if err := r.next(); err != nil {
			r.closed = true
			return 0, err
		}
	}
	n, err := r.body.Read(p[:min(int64(len(p)), r.left)])
	r.offset += int64(n)
	r.left -= int64(n)
	if err != nil && r.left == 0 {
		return n, nil // the part is complete
	}
	if err != nil {
		return n, fmt.Errorf("selfupdate: part %d: %w", r.offset/r.part+1, noEOF(err))
	}
	return n, nil
}

func (r *partReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	return r.body.Close()
}

// noEOF keeps an end inside a part from passing for the end of the file.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
