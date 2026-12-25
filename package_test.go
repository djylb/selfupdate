package selfupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func packageManifest() *Manifest {
	apk := artifactFor("app", "client.apk", FormatRaw, []byte("package"))
	apk.OS, apk.Arch, apk.Kind = "android", "arm64", KindAPK
	apk.Attrs = PackageAttrs{ApplicationID: "test.app", VersionCode: 7, CertificateSHA256: zero64, MinSDK: 21, ABI: "arm64-v8a"}
	apk.Mirrors = []Mirror{{URL: "https://cdn.invalid/files/client.apk"}}
	msi := artifactFor("app", "client.msi", FormatRaw, []byte("installer"))
	msi.OS, msi.Arch, msi.Kind = "windows", "amd64", KindMSI
	msi.Attrs = PackageAttrs{SignerSubject: "CN=Publisher", CertificateSHA256: zero64}
	file := artifactFor("app", "plain", FormatRaw, []byte("file"))
	file.OS, file.Arch = msi.OS, msi.Arch
	m := manifestOf("app", Release{Version: "2.0.0", MinPeerVersion: "1.5.0", Channels: []string{"stable"}, Rollout: &Rollout{Percent: 50}, Artifacts: []Artifact{apk, msi, file}})
	return m
}

func badMirror(url string, part int64) func(*Manifest) {
	return func(m *Manifest) { m.Releases[0].Artifacts[0].Mirrors = []Mirror{{URL: url, PartSize: part}} }
}

func TestSignedPackages(t *testing.T) {
	key := newTestKey(t)
	m := packageManifest()
	m.Releases[0].Artifacts[0].Mirrors[0].PartSize = 3
	data := mustSign(t, m, key)
	var env envelope
	must(t, json.Unmarshal(data, &env))
	strict, err := DecodeManifest(env.Payload)
	must(t, err)
	if !bytes.Equal(data, mustSign(t, strict, key)) {
		t.Fatal("package re-sign changed content")
	}
	opened, err := OpenManifest(data, key.trust(), testNow)
	must(t, err)
	r := &opened.Manifest.Releases[0]
	if r.MinPeerVersion != "1.5.0" || r.Rollout.Percent != 50 || r.Channels[0] != "stable" {
		t.Fatal("lost release metadata")
	}
	for _, a := range m.Releases[0].Artifacts {
		got, _ := selectArtifact(r, a.Name, Platform{OS: a.OS, Arch: a.Arch, Kind: a.Kind}, toSet(LibraryCapabilities()))
		if got == nil || got.URL != a.URL || got.Attrs != a.Attrs || !slices.Equal(got.Mirrors, a.Mirrors) {
			t.Fatalf("selected %+v for %s", got, a.URL)
		}
	}
	for _, field := range []string{"apk", "cdn.invalid", "test.app", "1.5.0", "stable", "50", "CN=Publisher"} {
		changed := env
		changed.Payload = bytes.Replace(env.Payload, []byte(field), []byte("changed"), 1)
		altered, marshalErr := json.Marshal(changed)
		must(t, marshalErr)
		if _, openErr := OpenManifest(altered, key.trust(), testNow); !errors.Is(openErr, ErrUnsigned) {
			t.Errorf("tampered %s: %v", field, openErr)
		}
	}
	for _, field := range []string{"mirrors", "part_size", "version_code", "min_peer_version", "package"} {
		payload := strings.Replace(string(env.Payload), `"`+field+`":`, `"future":true,"`+field+`":`, 1)
		if _, decodeErr := DecodeManifest([]byte(payload)); !errors.Is(decodeErr, ErrMalformedManifest) {
			t.Errorf("publisher accepted unknown field near %s", field)
		}
		_, openErr := OpenManifest(signRaw(t, key, payload), key.trust(), testNow)
		must(t, openErr)
	}
}

func TestPackageMatrix(t *testing.T) {
	k := newTestKey(t)
	for name, change := range map[string]func(*Manifest){
		"duplicate":      func(m *Manifest) { r := &m.Releases[0]; r.Artifacts = append(r.Artifacts, r.Artifacts[0]) },
		"no code":        func(m *Manifest) { m.Releases[0].Artifacts[0].Attrs.VersionCode = 0 },
		"no certificate": func(m *Manifest) { m.Releases[0].Artifacts[0].Attrs.CertificateSHA256 = "" },
		"no app":         func(m *Manifest) { m.Releases[0].Artifacts[0].Attrs.ApplicationID = "" },
		"no signer":      func(m *Manifest) { m.Releases[0].Artifacts[1].Attrs.SignerSubject = "" },
		"no digest":      func(m *Manifest) { m.Releases[0].Artifacts[1].Attrs.CertificateSHA256 = "" },
		"team for MSI":   func(m *Manifest) { m.Releases[0].Artifacts[1].Attrs = PackageAttrs{TeamID: "TEAM"} },
		"no team":        func(m *Manifest) { m.Releases[0].Artifacts[1].Kind = KindPKG },
		"no sha256":      func(m *Manifest) { m.Releases[0].Artifacts[0].SHA256 = "" },
		"negative part":  badMirror("https://cdn.invalid/a", -1),
		"part too large": badMirror("https://cdn.invalid/a", 7),
		"split host":     badMirror("https://cdn.invalid", 3),
		"split folder":   badMirror("https://cdn.invalid/a/", 3),
		"split query":    badMirror("https://cdn.invalid/a?b=1", 3),
		"relative":       badMirror("files/a", 0),
		"other scheme":   badMirror("ftp://cdn.invalid/a", 0),
		"credentials":    badMirror("https://user@cdn.invalid/a", 0),
		"invalid peer":   func(m *Manifest) { m.Releases[0].MinPeerVersion = "latest" },
	} {
		m := packageManifest()
		change(m)
		if _, err := SignManifest(m, k.priv); !errors.Is(err, ErrMalformedManifest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m := packageManifest()
	a := m.Releases[0].Artifacts[2]
	for _, kind := range []ArtifactKind{KindDEB, KindRPM, "custom-pkg"} {
		a.Kind = kind
		m.Releases[0].Artifacts = append(m.Releases[0].Artifacts, a)
	}
	_, err := OpenManifest(mustSign(t, m, k), k.trust(), testNow)
	must(t, err)
}

func TestPackageWithoutSigner(t *testing.T) {
	k := newTestKey(t)
	for _, kind := range []ArtifactKind{KindMSI, KindPKG} {
		m := packageManifest()
		a := &m.Releases[0].Artifacts[1]
		a.Kind, a.Attrs = kind, PackageAttrs{}
		opened, err := OpenManifest(mustSign(t, m, k), k.trust(), testNow)
		must(t, err)
		if got := opened.Manifest.Releases[0].Artifacts[1]; got.Attrs.NamesSigner() || got.SHA256 != a.SHA256 {
			t.Errorf("%s: %+v", kind, got)
		}
		a.SHA256, a.SHA512 = "", ""
		if _, err = SignManifest(m, k.priv); !errors.Is(err, ErrMalformedManifest) {
			t.Errorf("%s without a digest: %v", kind, err)
		}
	}
}

type mirrorTransport func(*http.Request) (*http.Response, error)

func (f mirrorTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestSplitMirror(t *testing.T) {
	const (
		whole = "package"
		part  = 3 // pac, kag, e
	)
	for name, tc := range map[string]struct {
		have    string // resumed prefix
		want    string // requests, as part name and range
		ranges  bool
		broken  string // part that ends early
		missing string
		err     error
	}{
		"whole":         {want: "client.apk.001 client.apk.002 client.apk.003", ranges: true},
		"inside":        {have: "pack", want: "client.apk.002bytes=1- client.apk.003", ranges: true},
		"boundary":      {have: "pac", want: "client.apk.002 client.apk.003", ranges: true},
		"last":          {have: "packag", want: "client.apk.003", ranges: true},
		"no ranges":     {have: "packa", want: "client.apk.002bytes=2- client.apk.003"},
		"short part":    {want: "client.apk.001 client.apk.002", ranges: true, broken: "client.apk.002", err: io.ErrUnexpectedEOF},
		"bad prefix":    {have: "xxxx", want: "client.apk.002bytes=1- client.apk.003 client.apk.001 client.apk.002 client.apk.003", ranges: true},
		"missing first": {want: "client.apk.001", missing: "client.apk.001", err: ErrHTTPStatus},
		"missing last":  {want: "client.apk.001 client.apk.002 client.apk.003", missing: "client.apk.003", err: ErrHTTPStatus},
	} {
		t.Run(name, func(t *testing.T) {
			m := packageManifest()
			a := m.Releases[0].Artifacts[0]
			mirror := Mirror{URL: a.Mirrors[0].URL, PartSize: part}
			files := mirror.Files(a.Size)
			var got []string
			client := &http.Client{Transport: mirrorTransport(func(req *http.Request) (*http.Response, error) {
				file := req.URL.Path[strings.LastIndexByte(req.URL.Path, '/')+1:]
				rng := req.Header.Get("Range")
				got = append(got, file+rng)
				i := slices.Index(files, req.URL.String())
				if i < 0 || file == tc.missing {
					return &http.Response{Request: req, StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
				}
				body := whole[i*part : min((i+1)*part, len(whole))]
				if file == tc.broken {
					body = body[:1]
				}
				resp := &http.Response{Request: req, StatusCode: http.StatusOK, Header: http.Header{}}
				if rng != "" && tc.ranges {
					from := int(rng[len("bytes=")] - '0')
					resp.StatusCode = http.StatusPartialContent
					resp.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, len(body)-1, len(body)))
					body = body[from:]
				}
				resp.Body = io.NopCloser(strings.NewReader(body))
				return resp, nil
			})}
			dst := filepath.Join(t.TempDir(), "file")
			must(t, os.WriteFile(dst, []byte(tc.have), 0o600))
			f, err := Download(t.Context(), mirror.Source(client), a, dst, DownloadOptions{})
			if !errors.Is(err, tc.err) {
				t.Fatalf("download: %v, want %v", err, tc.err)
			}
			if requests := strings.Join(got, " "); requests != tc.want {
				t.Errorf("requests %q, want %q", requests, tc.want)
			}
			if err != nil {
				if kept := readFile(t, dst); !strings.HasPrefix(whole, kept) {
					t.Errorf("kept %q", kept)
				}
				return
			}
			must(t, f.Close())
			if got := readFile(t, dst); got != whole {
				t.Errorf("downloaded %q", got)
			}
		})
	}
}

func TestSplitMirrorFiles(t *testing.T) {
	for size, want := range map[int64]string{4: "a.001 a.002", 6: "a.001 a.002", 7: "a.001 a.002 a.003"} {
		if got := strings.Join(Mirror{URL: "a", PartSize: 3}.Files(size), " "); got != want {
			t.Errorf("%d bytes: %s, want %s", size, got, want)
		}
	}
	if got := (Mirror{URL: "a"}).Files(7); !slices.Equal(got, []string{"a"}) {
		t.Errorf("whole file: %v", got)
	}
	src := Mirror{URL: "https://cdn.invalid/a", PartSize: 3}.Source(nil)
	if _, _, err := src.Open(t.Context(), Artifact{Size: UnknownSize}, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown size: %v", err)
	}
}

type countedBody struct {
	io.Reader
	open *int
}

func (b countedBody) Close() error { *b.open--; return nil }

// TestSplitMirrorSigned follows a split file, an exact multiple of its
// parts, from the signed manifest to the download.
func TestSplitMirrorSigned(t *testing.T) {
	key := newTestKey(t)
	m := packageManifest()
	pinned := artifactFor("app", "client.apk", FormatRaw, []byte("abcdef"))
	a := &m.Releases[0].Artifacts[0]
	a.Size, a.SHA256, a.SHA512 = pinned.Size, pinned.SHA256, pinned.SHA512
	a.Mirrors[0].PartSize = 3
	open := 0
	content := map[string]string{"client.apk.001": "abc", "client.apk.002": "def"}
	client := &http.Client{Transport: mirrorTransport(func(req *http.Request) (*http.Response, error) {
		part, ok := content[req.URL.Path[strings.LastIndexByte(req.URL.Path, '/')+1:]]
		if !ok {
			t.Errorf("unexpected request %s", req.URL)
		}
		open++
		return &http.Response{Request: req, StatusCode: http.StatusOK, Body: countedBody{strings.NewReader(part), &open}}, nil
	})}
	r, err := NewResolver(ResolverConfig{Product: m.Product, Trust: key.trust(), Sources: []Source{memSource{doc: mustSign(t, m, key)}},
		MirrorClient: client, Clock: testClock()})
	must(t, err)
	res, err := r.Exact(t.Context(), "2.0.0", Platform{OS: a.OS, Arch: a.Arch, Kind: a.Kind}, "")
	must(t, err)
	if !slices.Equal(res.URLs, []string{a.URL}) {
		t.Errorf("URLs %v name a split mirror", res.URLs)
	}
	dst := filepath.Join(t.TempDir(), "file")
	f, err := res.Download(t.Context(), dst, DownloadOptions{})
	must(t, err)
	must(t, f.Close())
	if got := readFile(t, dst); got != "abcdef" || open != 0 {
		t.Errorf("downloaded %q, %d bodies left open", got, open)
	}
	one := *m
	one.Releases = []Release{{Version: "2.0.0", Artifacts: []Artifact{*a}}}
	must(t, VerifyMirrors(t.Context(), &one, client))
	content["client.apk.002"] = "dex"
	if err = VerifyMirrors(t.Context(), &one, client); !errors.Is(err, ErrDigestMismatch) || open != 0 {
		t.Errorf("wrong part: %v, %d bodies left open", err, open)
	}
}

func TestDownloadUnpacked(t *testing.T) {
	key := newTestKey(t)
	m := packageManifest()
	a := &m.Releases[0].Artifacts[0]
	raw := []byte("package")
	compressed := gzipOf(t, raw)
	transfer := artifactFor(a.Name, "client.apk.gz", FormatGzip, compressed)
	pin := FilePin{Size: a.Size, SHA256: a.SHA256}
	a.URL, a.Format, a.Size, a.SHA256, a.SHA512 = transfer.URL, transfer.Format, transfer.Size, transfer.SHA256, ""
	clock := testClock()
	dir := t.TempDir()
	ctx := t.Context()
	dst := filepath.Join(dir, "installed")
	cache := filepath.Join(dir, "compressed")
	opts := DownloadOptions{CompressedPath: cache, MaxUnpackedSize: pin.Size}
	resolvePackage := func() *Resolution {
		t.Helper()
		src := memSource{doc: mustSign(t, m, key), data: map[string][]byte{a.URL: compressed}}
		r, err := NewResolver(ResolverConfig{Product: m.Product, Trust: key.trust(), Sources: []Source{src}, Clock: clock})
		must(t, err)
		res, err := r.Exact(ctx, "2.0.0", Platform{OS: a.OS, Arch: a.Arch, Kind: a.Kind}, "")
		must(t, err)
		return res
	}
	original, err := resolvePackage().DownloadPackage(ctx, cache, opts)
	must(t, err)
	must(t, original.File.Close())
	if readFile(t, cache) != string(compressed) {
		t.Fatal("gzip without unpacked pins was decoded")
	}
	for _, bad := range []FilePin{{Size: pin.Size}, {SHA256: pin.SHA256}} {
		a.Unpacked = &bad
		if _, err = SignManifest(m, key.priv); !errors.Is(err, ErrMalformedManifest) {
			t.Fatalf("incomplete pins: %v", err)
		}
	}
	for _, bad := range []FilePin{{Size: pin.Size, SHA256: zero64}, {Size: pin.Size - 1, SHA256: pin.SHA256}} {
		a.Unpacked = &bad
		if _, err = resolvePackage().DownloadPackage(ctx, dst, opts); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("unpacked mismatch: %v", err)
		}
		if _, err = os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("left invalid package: %v", err)
		}
	}
	a.Unpacked = &pin
	res := resolvePackage()
	res.Artifact.Unpacked.Size = 1
	if _, err = res.DownloadPackage(ctx, dst, DownloadOptions{MaxUnpackedSize: 1}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("limit: %v", err)
	}
	verified, err := res.DownloadPackage(ctx, dst, opts)
	must(t, err)
	got, err := io.ReadAll(verified.File)
	must(t, err)
	must(t, verified.File.Close())
	if !bytes.Equal(got, raw) || verified.Attrs != a.Attrs {
		t.Fatalf("unpacked package %q, %+v", got, verified.Attrs)
	}
	if _, err = res.DownloadPackage(ctx, dst, DownloadOptions{}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrote existing destination: %v", err)
	}
}
