package releasesrc

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/djylb/selfupdate"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type reply struct {
	path, body string
	status     int
}

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error { b.closed = true; return nil }

// scripted checks request order, ensures no request starts after
// cancellation, and checks every returned body was closed.
func scripted(t *testing.T, steps ...reply) *http.Client {
	t.Helper()
	var bodies []*trackedBody
	t.Cleanup(func() {
		if len(steps) > 0 {
			t.Errorf("missing request to %s", steps[0].path)
		}
		for _, b := range bodies {
			if !b.closed {
				t.Error("response body left open")
			}
		}
	})
	return &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		if len(steps) == 0 {
			t.Fatalf("unexpected request to %s", r.URL)
		}
		step := steps[0]
		steps = steps[1:]
		if got := r.URL.RequestURI(); got != step.path || r.Method != http.MethodGet || r.Context().Err() != nil {
			t.Fatalf("request %s %s, want GET %s, ctx error %v", r.Method, got, step.path, r.Context().Err())
		}
		b := &trackedBody{Reader: strings.NewReader(step.body)}
		bodies = append(bodies, b)
		return &http.Response{StatusCode: step.status, Status: http.StatusText(step.status), Body: b, ContentLength: -1, Request: r}, nil
	})}
}

const (
	testRepo   = "org/data"
	fileName   = "file"
	secondBody = "two"
	latest     = "/repos/org/data/releases/latest"
	download   = "/org/data/releases/download/v1/file"
	mirror1    = "/one/gh/org/data@release/file"
	mirror2    = "/two/gh/org/data@release/file"
)

var twoMirrors = []string{"https://mirror.test/one/gh/{repo}@release/{file}", "https://mirror.test/two/gh/{repo}@release/{file}"}

func digest(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

func repository(t *testing.T, client *http.Client, mirrors []string, c Config) *Source {
	t.Helper()
	c.Client, c.TrustClient = client, &http.Client{}
	s, err := Release(testRepo, Endpoints{Mirrors: mirrors}, c)
	if err != nil {
		t.Fatal(err)
	}
	s.trustClient = client // Script metadata without a live TLS endpoint.
	return s
}

func direct(t *testing.T, client *http.Client, sum string, c Config) *Source {
	t.Helper()
	c.Client, c.TrustClient = client, &http.Client{}
	s, err := Direct(Templates{File: "https://files.test/{file}", SHA256: sum}, c)
	if err != nil {
		t.Fatal(err)
	}
	s.trustClient = client // Script metadata without a live TLS endpoint.
	return s
}

func metadata(sum, size string) string {
	return fmt.Sprintf(`{"tag_name":"v1","assets":[{"name":"file","digest":%q,"size":%s}]}`, "sha256:"+sum, size)
}

func asset(name string) (Asset, *selfupdate.Buffer) {
	b := new(selfupdate.Buffer)
	return Asset{Name: name, Dest: b}, b
}

func TestRelease(t *testing.T) {
	sum := digest("good")
	s := repository(t, scripted(t,
		reply{latest, metadata(strings.ToUpper(sum), "4"), 200},
		reply{download, "oops", 200},
		reply{mirror1, "good", 200},
	), twoMirrors, Config{})
	missing, _ := asset("missing")
	fresh, got := asset(fileName)
	held, _ := asset(fileName)
	held.HaveDigest = strings.ToUpper(sum)
	rs := s.Pull(t.Context(), []Asset{missing, fresh, held})
	if len(rs) != 3 || rs[0].Name != "missing" || !errors.Is(rs[0].Err, ErrMetadata) {
		t.Fatalf("results: %+v", rs)
	}
	if r := rs[1]; r.Err != nil || r.Unchanged || string(got.Bytes()) != "good" || r.Digest != sum || r.Version != "v1" || r.Tag != "v1" || !strings.HasSuffix(r.URL, mirror1) {
		t.Fatalf("mirror result: %+v %q", r, got.Bytes())
	}
	if r := rs[2]; r.Err != nil || !r.Unchanged || r.Digest != sum || r.Version != "v1" {
		t.Fatalf("held result: %+v", r)
	}
}

// Without the release API, each mirror is checked against its own checksum
// file.
func TestMirrorsOwnChecksums(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(fmt.Sprint("cached=", cached), func(t *testing.T) {
			steps := []reply{
				{latest, "", 403},
				{mirror1 + ".sha256sum", digest("one"), 200}, {mirror1, secondBody, 200},
				{mirror2 + ".sha256sum", digest(secondBody) + "\t*file\r\n", 200},
			}
			a, got := asset(fileName)
			if cached {
				a.HaveDigest = digest(secondBody)
			} else {
				steps = append(steps, reply{mirror2, secondBody, 200})
			}
			r := repository(t, scripted(t, steps...), twoMirrors, Config{}).Pull(t.Context(), []Asset{a})[0]
			if r.Err != nil || r.Digest != digest(secondBody) || r.Version != digest(secondBody)[:12] || r.Tag != "" || !strings.HasSuffix(r.URL, mirror2) ||
				r.Unchanged != cached || (!cached && string(got.Bytes()) != secondBody) {
				t.Fatalf("result: %+v %q", r, got.Bytes())
			}
		})
	}
}

func TestLimitsAndMalformedResponses(t *testing.T) {
	for _, tc := range []struct {
		name, metadata, body string
		want                 error
		limit                int64
		requestBody          bool
	}{
		{"short", metadata(digest("x"), "2"), "x", io.ErrUnexpectedEOF, 5, true},
		{"long", metadata(digest("xx"), "1"), "xx", selfupdate.ErrTooLarge, 5, true},
		{"zero size", metadata(digest("x"), "0"), "", selfupdate.ErrDigestMismatch, 5, false},
		{"negative size", metadata(digest("x"), "-1"), "", ErrMetadata, 5, false},
		{"published over limit", metadata(digest("x"), "6"), "", selfupdate.ErrTooLarge, 5, false},
		{"missing size", metadata(digest("xx"), "null"), "", ErrMetadata, 1, false},
		{"digest mismatch", metadata(digest("x"), "1"), "y", selfupdate.ErrDigestMismatch, 1, true},
		{"bad digest", metadata(strings.Repeat("x", 64), "1"), "", ErrMetadata, 1, false},
		{"trailing JSON", metadata(digest("x"), "1") + " {}", "", ErrMetadata, 1, false},
		{"missing tag", "{}", "", ErrMetadata, 1, false},
		{"ambiguous", `{"tag_name":"v1","assets":[{"name":"file"},{"name":"file","digest":"sha256:` + digest("x") + `"}]}`, "", ErrMetadata, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := []reply{{latest, tc.metadata, 200}}
			if tc.requestBody {
				steps = append(steps, reply{download, tc.body, 200})
			}
			a, got := asset(fileName)
			a.Limit = tc.limit
			r := repository(t, scripted(t, steps...), []string{}, Config{}).Pull(t.Context(), []Asset{a})[0]
			// Only a short download leaves a prefix, for resumption.
			if !errors.Is(r.Err, tc.want) || (len(got.Bytes()) != 0) != errors.Is(tc.want, io.ErrUnexpectedEOF) {
				t.Fatalf("result: %+v, kept %q", r, got.Bytes())
			}
		})
	}
}

func TestMetadataAndChecksumBounds(t *testing.T) {
	meta := metadata(digest(""), "0")
	s := repository(t, scripted(t, reply{latest, meta + " ", 200}), []string{}, Config{MetadataLimit: int64(len(meta))})
	a, _ := asset(fileName)
	if r := s.Pull(t.Context(), []Asset{a})[0]; !errors.Is(r.Err, selfupdate.ErrTooLarge) {
		t.Fatalf("metadata limit: %+v", r)
	}
	for _, body := range []string{"bad", digest("x") + "\n" + digest("y"), digest("x") + " " + strings.Repeat(" ", 64)} {
		src := direct(t, scripted(t, reply{"/file.sum", body, 200}), "https://files.test/{file}.sum", Config{ChecksumLimit: 128})
		if r := src.Pull(t.Context(), []Asset{a})[0]; r.Err == nil {
			t.Fatalf("checksum %q: %+v", body, r)
		}
	}
}

// A zero-byte file is a file like any other.
func TestEscapingAndEmptyFile(t *testing.T) {
	s := direct(t, scripted(t, reply{"/a%20%23+?q=a+%23%2B", digest(""), 200}, reply{"/a%20%23+", "", 200}),
		"https://files.test/{file}?q={file}", Config{})
	a, got := asset("a #+")
	a.Limit = math.MaxInt64 - 1
	_, _ = got.Write([]byte("stale"))
	r := s.Pull(t.Context(), []Asset{a})[0]
	if r.Err != nil || r.Unchanged || len(got.Bytes()) != 0 || r.Digest != digest("") {
		t.Fatalf("result: %+v %q", r, got.Bytes())
	}
}

func TestInvalidConfig(t *testing.T) {
	client := scripted(t)
	ok := Config{Client: client, TrustClient: &http.Client{}}
	for name, err := range map[string]error{
		"no client": func() error {
			_, err := Release(testRepo, Endpoints{}, Config{})
			return err
		}(),
		"dot repo":  func() error { _, err := Release("../data", Endpoints{}, ok); return err }(),
		"deep repo": func() error { _, err := Release("a/b/c", Endpoints{}, ok); return err }(),
		"metadata limit": func() error {
			_, err := Release(testRepo, Endpoints{}, Config{Client: client, MetadataLimit: -1})
			return err
		}(),
		"checksum limit": func() error {
			_, err := Release(testRepo, Endpoints{}, Config{Client: client, ChecksumLimit: -1})
			return err
		}(),
		"manifest name": func() error {
			_, err := Release(testRepo, Endpoints{}, Config{Client: client, Manifest: "a/b"})
			return err
		}(),
		"API query": func() error {
			_, err := Release(testRepo, Endpoints{API: "https://test/?q=x"}, ok)
			return err
		}(),
		"mirror no file": func() error {
			_, err := Release(testRepo, Endpoints{Mirrors: []string{"https://m.test/x"}}, ok)
			return err
		}(),
		"mirror scheme": func() error {
			_, err := Release(testRepo, Endpoints{Mirrors: []string{"ftp://m.test/{file}"}}, ok)
			return err
		}(),
		"direct no file": func() error {
			_, err := Direct(Templates{File: "https://files.test", SHA256: "https://files.test/{file}"}, ok)
			return err
		}(),
		"direct no sum": func() error {
			_, err := Direct(Templates{File: "https://files.test/{file}"}, ok)
			return err
		}(),
		"direct bad scheme": func() error {
			_, err := Direct(Templates{File: "file:///{file}", SHA256: "https://files.test/{file}"}, ok)
			return err
		}(),
	} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s := repository(t, client, nil, Config{})
	b := new(selfupdate.Buffer)
	assets := []Asset{{Dest: b}, {Name: "../a", Dest: b}, {Name: "a\\b", Dest: b}, {Name: fileName, Limit: -1, Dest: b},
		{Name: fileName}, {Name: fileName, Dest: b, HaveDigest: "abc"}}
	for _, r := range s.Pull(t.Context(), assets) {
		if !errors.Is(r.Err, ErrInvalid) {
			t.Fatalf("invalid asset: %+v", r)
		}
	}
	if got := s.Pull(t.Context(), nil); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestRedirectAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	refused := http.ErrNotSupported
	var calls int
	body := &trackedBody{Reader: strings.NewReader("")}
	client := &http.Client{
		Transport: transport(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://redirect.test/file"}}, Body: body, Request: r}, nil
		}),
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if req.URL.Host != "redirect.test" {
				t.Errorf("redirect to %s", req.URL)
			}
			cancel()
			return refused
		},
	}
	a, _ := asset("a")
	b, _ := asset("b")
	rs := repository(t, client, nil, Config{}).Pull(ctx, []Asset{a, b})
	if calls != 1 || !body.closed || !errors.Is(rs[0].Err, refused) || !errors.Is(rs[1].Err, context.Canceled) {
		t.Fatalf("calls %d, closed %t, results %+v", calls, body.closed, rs)
	}
}

func TestConcurrentPull(t *testing.T) {
	const body = "body"
	src := direct(t, &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		text := body
		if strings.HasSuffix(r.URL.Path, ".sum") {
			text = digest(body)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(text)), Request: r}, nil
	})}, "https://files.test/{file}.sum", Config{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			a, got := asset(fileName)
			a.Limit = int64(len(body))
			if r := src.Pull(t.Context(), []Asset{a})[0]; r.Err != nil || string(got.Bytes()) != body {
				t.Errorf("result: %+v", r)
			}
		})
	}
	wg.Wait()
}

// Each candidate's failure is reported, classified by errors.Is.
func TestCandidateErrors(t *testing.T) {
	s := repository(t, scripted(t,
		reply{latest, "", http.StatusForbidden},
		reply{mirror1 + ".sha256sum", "invalid", http.StatusOK},
		reply{mirror2 + ".sha256sum", digest("expected"), http.StatusOK},
		reply{mirror2, "incorrect", http.StatusOK},
	), twoMirrors, Config{})
	a, got := asset(fileName)
	r := s.Pull(t.Context(), []Asset{a})[0]
	if !errors.Is(r.Err, selfupdate.ErrHTTPStatus) || !strings.Contains(r.Err.Error(), latest) ||
		!errors.Is(r.Err, selfupdate.ErrDigestMismatch) || !errors.Is(r.Err, ErrMetadata) || len(got.Bytes()) != 0 {
		t.Fatalf("source errors: %+v", r)
	}
}

func TestReadFailureAndReportedLength(t *testing.T) {
	for _, over := range []bool{false, true} {
		t.Run(fmt.Sprint("over=", over), func(t *testing.T) {
			b := &trackedBody{Reader: iotest.ErrReader(io.ErrUnexpectedEOF)}
			src := direct(t, &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
				length := int64(-1)
				if over {
					length = 4097
				}
				return &http.Response{StatusCode: http.StatusOK, Body: b, ContentLength: length, Request: r}, nil
			})}, "https://files.test/{file}.sum", Config{})
			a, _ := asset(fileName)
			r := src.Pull(t.Context(), []Asset{a})[0]
			want := io.ErrUnexpectedEOF
			if over {
				want = selfupdate.ErrTooLarge
			}
			if !errors.Is(r.Err, want) || !b.closed {
				t.Fatalf("read: %+v, closed %t", r, b.closed)
			}
		})
	}
}

func TestReleasePrimaryAndStaleMirror(t *testing.T) {
	const content = "current"
	meta := strings.Replace(metadata(digest(content), "7"), "v1", "v1/beta", 1)
	tagged := strings.Replace(download, "v1", "v1%2Fbeta", 1)
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprint("fallback=", fallback), func(t *testing.T) {
			steps := []reply{{latest, meta, http.StatusOK}}
			if fallback {
				steps = append(steps, reply{tagged, "", http.StatusNotFound}, reply{mirror1, "oldfile", http.StatusOK})
			} else {
				steps = append(steps, reply{tagged, content, http.StatusOK})
			}
			src := repository(t, scripted(t, steps...), twoMirrors[:1], Config{MetadataLimit: int64(len(meta))})
			a, got := asset(fileName)
			a.Limit = 7
			r := src.Pull(t.Context(), []Asset{a})[0]
			if fallback {
				if !errors.Is(r.Err, selfupdate.ErrDigestMismatch) || len(got.Bytes()) != 0 {
					t.Fatalf("stale mirror: %+v", r)
				}
			} else if r.Err != nil || string(got.Bytes()) != content || r.Version != "v1/beta" || !strings.HasSuffix(r.URL, tagged) {
				t.Fatalf("tagged file: %+v", r)
			}
		})
	}
}

// As a selfupdate.Source, a release serves its manifest and artifacts by
// file name from the latest release, falling back to mirrors.
func TestSource(t *testing.T) {
	s := repository(t, scripted(t,
		reply{"/org/data/releases/latest/download/manifest.json", "", http.StatusNotFound},
		reply{"/one/gh/org/data@release/manifest.json", "signed", http.StatusOK},
		reply{"/org/data/releases/latest/download/app.tar.gz", "app", http.StatusOK},
		reply{"/abs/app", "abs", http.StatusOK},
	), twoMirrors, Config{})
	var _ selfupdate.Source = s
	if urls := s.ArtifactURLs(selfupdate.Artifact{URL: "app.tar.gz"}); len(urls) != 3 || !strings.HasSuffix(urls[0], "/releases/latest/download/app.tar.gz") {
		t.Fatalf("artifact URLs = %v", urls)
	}
	if b, err := s.Fetch(t.Context()); err != nil || string(b) != "signed" {
		t.Fatalf("fetch: %q %v", b, err)
	}
	// In the scripted order: a release file name, then an absolute URL.
	for _, c := range []struct{ url, want string }{{"app.tar.gz", "app"}, {"https://abs.test/abs/app", "abs"}} {
		url, want := c.url, c.want
		r, start, err := s.Open(t.Context(), selfupdate.Artifact{URL: url}, 0)
		if err != nil || start != 0 {
			t.Fatalf("open %s: %v", url, err)
		}
		b, _ := io.ReadAll(r)
		_ = r.Close()
		if string(b) != want {
			t.Fatalf("open %s: %q", url, b)
		}
	}
	for _, bad := range []string{"../x", "dir/x", "ftp://x.test/a"} {
		if _, _, err := s.Open(t.Context(), selfupdate.Artifact{URL: bad}, 0); !errors.Is(err, selfupdate.ErrMalformedManifest) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestFixedTagRewrite(t *testing.T) {
	const (
		tag      = "v1/beta"
		pin      = "/repos/org/data/releases/tags/v1%2Fbeta"
		target   = "/org/data/releases/download/v1%2Fbeta/file"
		manifest = "/org/data/releases/download/v1%2Fbeta/manifest.json"
		mirror   = "https://mirror.example/old/{file}"
	)
	meta := strings.Replace(metadata(digest("good"), "4"), "v1", tag, 1)
	trust := scripted(t, reply{manifest, "signed", http.StatusOK}, reply{pin, meta, http.StatusOK})
	files := scripted(t, reply{target, "", http.StatusNotFound}, reply{"/fixed/v1%2Fbeta/file", "good", http.StatusOK})
	s, err := Release(testRepo, Endpoints{Tag: tag, Mirrors: []string{mirror}}, Config{
		Client:      files,
		TrustClient: &http.Client{},
		OnArtifactURL: func(source ArtifactSource, rawURL string) (string, error) {
			if source.Tag != tag {
				t.Errorf("hook tag: %q", source.Tag)
			}
			if source.Mirror == mirror {
				return "http://mirror.example/fixed/v1%2Fbeta/file", nil
			}
			return rawURL, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.trustClient = trust
	if b, err := s.Fetch(t.Context()); err != nil || string(b) != "signed" {
		t.Fatalf("fixed manifest: %q, %v", b, err)
	}
	a, got := asset(fileName)
	r := s.Pull(t.Context(), []Asset{a})[0]
	if r.Err != nil || r.Version != tag || !strings.HasPrefix(r.URL, "http://") || string(got.Bytes()) != "good" {
		t.Fatalf("fixed release: %+v, %q", r, got.Bytes())
	}
	t.Run("invalid tag", func(t *testing.T) {
		_, err := Release(testRepo, Endpoints{Tag: ".."}, Config{Client: scripted(t), TrustClient: &http.Client{}})
		var field *FieldError
		if !errors.Is(err, ErrInvalid) || !errors.As(err, &field) || field.Field != "Tag" {
			t.Fatalf("invalid release tag: %v", err)
		}
	})
	t.Run("mismatched tag", func(t *testing.T) {
		s, err := Release(testRepo, Endpoints{Tag: tag, Mirrors: []string{}}, Config{Client: scripted(t), TrustClient: &http.Client{}})
		if err != nil {
			t.Fatal(err)
		}
		s.trustClient = scripted(t, reply{pin, metadata(digest("good"), "4"), http.StatusOK})
		if r := s.Pull(t.Context(), []Asset{a})[0]; !errors.Is(r.Err, ErrMetadata) {
			t.Fatalf("wrong release accepted: %+v", r)
		}
	})
}

func TestAbsoluteArtifactMirrorFallback(t *testing.T) {
	const (
		file   = "an app"
		first  = "https://first.example/{file}"
		second = "https://second.example/{file}"
	)
	client := scripted(t,
		reply{"/prefix/an%20app?response=1", "", http.StatusNotFound},
		reply{"/tag/an%20app", "payload", http.StatusOK},
	)
	var sources []string
	src := repository(t, client, []string{first, second}, Config{
		OnArtifactURL: func(source ArtifactSource, rawURL string) (string, error) {
			sources = append(sources, source.Mirror)
			switch source.Mirror {
			case first:
				return "/relative", nil // Invalid candidates are skipped.
			case second:
				return "http://second.example/tag/" + strings.TrimPrefix(rawURL, "https://second.example/"), nil
			default:
				return rawURL, nil
			}
		},
	})
	a := selfupdate.Artifact{Name: "logical", URL: "https://primary.example/prefix/" + strings.ReplaceAll(file, " ", "%20") + "?response=1"}
	r, start, err := src.Open(t.Context(), a, 25)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if closeErr := r.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if start != 0 || string(b) != "payload" || err != nil || strings.Join(sources, ",") != ","+first+","+second {
		t.Fatalf("mirror open: %q at %d, %v, candidates %v", b, start, err, sources)
	}
}
