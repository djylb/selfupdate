package selfupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func packageManifest() *Manifest {
	apk := artifactFor("app", "client.apk", FormatRaw, []byte("package"))
	apk.OS, apk.Arch, apk.Kind = "android", "arm64", KindAPK
	apk.Attrs = PackageAttrs{ApplicationID: "test.app", VersionCode: 7, CertificateSHA256: zero64, MinSDK: 21, ABI: "arm64-v8a"}
	apk.Mirror = map[string]MirrorRef{"cache": {Commit: strings.Repeat("a", 40)}}
	msi := artifactFor("app", "client.msi", FormatRaw, []byte("installer"))
	msi.OS, msi.Arch, msi.Kind = "windows", "amd64", KindMSI
	msi.Attrs = PackageAttrs{SignerSubject: "CN=Publisher", CertificateSHA256: zero64}
	file := artifactFor("app", "plain", FormatRaw, []byte("file"))
	file.OS, file.Arch = msi.OS, msi.Arch
	m := manifestOf("app", Release{Version: "2.0.0", MinPeerVersion: "1.5.0", Channels: []string{"stable"}, Rollout: &Rollout{Percent: 50}, Artifacts: []Artifact{apk, msi, file}})
	m.Sources = []MirrorSource{{ID: "cache", Repository: "owner/files"}}
	return m
}

func TestSignedPackages(t *testing.T) {
	key := newTestKey(t)
	m := packageManifest()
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
	if r.MinPeerVersion != "1.5.0" || r.Rollout.Percent != 50 || r.Channels[0] != "stable" || opened.Manifest.Sources[0] != m.Sources[0] {
		t.Fatal("lost release metadata")
	}
	for _, a := range m.Releases[0].Artifacts {
		got, _ := selectArtifact(r, a.Name, Platform{OS: a.OS, Arch: a.Arch, Kind: a.Kind}, toSet(LibraryCapabilities()))
		if got == nil || got.URL != a.URL || got.Attrs != a.Attrs || got.Mirror["cache"] != a.Mirror["cache"] {
			t.Fatalf("selected %+v for %s", got, a.URL)
		}
	}
	for _, field := range []string{"apk", "owner/files", strings.Repeat("a", 40), "test.app", "1.5.0", "stable", "50", "CN=Publisher"} {
		changed := env
		changed.Payload = bytes.Replace(env.Payload, []byte(field), []byte("changed"), 1)
		altered, marshalErr := json.Marshal(changed)
		must(t, marshalErr)
		if _, openErr := OpenManifest(altered, key.trust(), testNow); !errors.Is(openErr, ErrUnsigned) {
			t.Errorf("tampered %s: %v", field, openErr)
		}
	}
	for _, field := range []string{"repository", "commit", "version_code", "min_peer_version", "package"} {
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
		"no team":        func(m *Manifest) { m.Releases[0].Artifacts[1].Kind = KindPKG },
		"no sha256":      func(m *Manifest) { m.Releases[0].Artifacts[0].SHA256 = "" },
		"no mirror":      func(m *Manifest) { m.Sources = nil },
		"short commit":   func(m *Manifest) { m.Releases[0].Artifacts[0].Mirror["cache"] = MirrorRef{Commit: "abc"} },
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

type mirrorTransport func(*http.Request) (*http.Response, error)

func (f mirrorTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestRepositoryMirror(t *testing.T) {
	key := newTestKey(t)
	m := packageManifest()
	a := &m.Releases[0].Artifacts[0]
	a.URL = "https://origin.invalid/releases/client%20file.apk?ignored=1#fragment"
	want := "https://cache.invalid/files/owner/files@" + a.Mirror["cache"].Commit + "/client%20file.apk"
	client := &http.Client{Transport: mirrorTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != want || req.Header.Get("Range") != "bytes=3-" {
			t.Fatalf("mirror request %s, headers %v", req.URL, req.Header)
		}
		return &http.Response{Request: req, StatusCode: http.StatusPartialContent, Header: http.Header{"Content-Range": {"bytes 3-6/7"}}, Body: io.NopCloser(strings.NewReader("kage"))}, nil
	})}
	bind := RepositoryMirror("cache", "https://cache.invalid/files/", client)
	src := memSource{doc: mustSign(t, m, key), data: map[string][]byte{a.URL: []byte("pac")}}
	r, err := NewResolver(ResolverConfig{Product: m.Product, Trust: key.trust(), Sources: []Source{src}, Mirror: bind, Clock: testClock()})
	must(t, err)
	ctx := t.Context()
	result, err := r.Exact(ctx, "2.0.0", Platform{OS: a.OS, Arch: a.Arch, Kind: a.Kind}, "")
	must(t, err)
	if len(result.URLs) != 1 || result.URLs[0] != want {
		t.Fatalf("mirror URLs %v", result.URLs)
	}
	f, err := result.Download(ctx, filepath.Join(t.TempDir(), "file"), DownloadOptions{})
	must(t, err)
	must(t, f.Close())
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
