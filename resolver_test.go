package selfupdate

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djylb/timeshim"
)

type resolverSource struct {
	*DirSource
	fetchErr error
	urls     []string
}

func (s resolverSource) Fetch(ctx context.Context) ([]byte, error) {
	if s.fetchErr != nil {
		return nil, s.fetchErr
	}
	return s.DirSource.Fetch(ctx)
}

func (s resolverSource) Open(ctx context.Context, a Artifact, offset int64) (io.ReadCloser, int64, error) {
	if s.fetchErr != nil {
		return nil, 0, s.fetchErr
	}
	return s.DirSource.Open(ctx, a, offset)
}

func (s resolverSource) ArtifactURLs(_ Artifact) []string { return s.urls }

func TestResolver(t *testing.T) {
	key := newTestKey(t)
	data := []byte("release")
	file := artifactFor("app", "app.bin", FormatRaw, data)
	file.OS, file.Arch = "linux", "arm"
	v5, v6, v7 := file, file, file
	v5.Variant, v6.Variant, v7.Variant = "v5", "v6", "v7"
	image := v7
	image.Kind, image.Image, image.SHA512 = KindImage, "registry.example/app", ""
	image.URL, image.Format = "", FormatUnknown
	archive := v7
	archive.Kind, archive.Format = KindArchive, FormatZip
	m := manifestOf("app", Release{Version: "2.0.0", Artifacts: []Artifact{v5, v6, v7, archive, image}})
	good, bad := t.TempDir(), t.TempDir()
	must(t, os.WriteFile(filepath.Join(good, "manifest.json"), mustSign(t, m, key), 0o600))
	must(t, os.WriteFile(filepath.Join(bad, "manifest.json"), mustSign(t, m, newTestKey(t)), 0o600))
	must(t, os.WriteFile(filepath.Join(bad, "app.bin"), []byte("invalid"), 0o600))
	must(t, os.WriteFile(filepath.Join(good, "app.bin"), data, 0o600))

	primary := resolverSource{DirSource: &DirSource{Dir: good}, urls: []string{"app.bin"}}
	fallback := resolverSource{DirSource: &DirSource{Dir: bad}, urls: []string{"mirror/app.bin"}}
	offline := resolverSource{fetchErr: errors.New("offline")}
	clock := timeshim.NewFake(testNow)
	newResolver := func(sources ...Source) *Resolver {
		t.Helper()
		r, err := NewResolver(ResolverConfig{Sources: sources, Trust: key.trust(), Product: "app", Clock: clock, MinSerial: 1})
		must(t, err)
		return r
	}
	reason := func(err error, want ResolveReason) {
		t.Helper()
		var got *ResolveError
		if !errors.As(err, &got) || got.Reason != want {
			t.Fatalf("reason = %v, want %d", err, want)
		}
	}
	ctx := t.Context()
	r := newResolver(offline, primary, fallback)
	p := Platform{OS: "linux", Arch: "arm", Variant: "v7", Kind: KindFile}
	for _, variant := range []string{"v5", "v6", "v7"} {
		p.Variant = variant
		got, err := r.Exact(ctx, "2.0.0", p, "")
		must(t, err)
		if got.Artifact.Variant != variant || got.Release.Version != "2.0.0" || got.Opened == nil || got.Serial != 1 ||
			!slices.Equal(got.URLs, []string{"app.bin", "mirror/app.bin"}) {
			t.Fatalf("resolution = %+v", got)
		}
	}
	p.Kind = KindArchive
	got, err := r.Upgrade(ctx, Query{Current: "1.0.0", Target: "2.0.0"}, p)
	must(t, err)
	if got == nil || got.Artifact.Kind != KindArchive {
		t.Fatalf("upgrade = %+v", got)
	}
	if _, upgradeErr := r.Upgrade(ctx, Query{Current: "2.0.0"}, p); !errors.Is(upgradeErr, ErrNoUpgrade) {
		t.Fatalf("no upgrade = %v", upgradeErr)
	}
	if _, configErr := NewResolver(ResolverConfig{}); !errors.Is(configErr, ErrInvalid) {
		t.Fatalf("invalid config = %v", configErr)
	}
	p.Kind = KindImage
	got, err = r.Exact(ctx, "2.0.0", p, "")
	must(t, err)
	if want := image.Image + "@" + image.Digest(); !slices.Equal(got.URLs, []string{want}) {
		t.Fatalf("image = %v, want %q", got.URLs, want)
	}
	_, err = r.Exact(ctx, "1.0.0", p, "")
	reason(err, ReasonNoVersion)
	p.Variant = ""
	_, err = r.Exact(ctx, "2.0.0", p, "")
	reason(err, ReasonNoPlatform)
	_, err = newResolver(fallback).Exact(ctx, "2.0.0", p, "")
	reason(err, ReasonBadSignature)
	_, err = newResolver(offline).Exact(ctx, "2.0.0", p, "")
	reason(err, ReasonUnreachable)

	p.Variant, p.Kind = "v7", KindFile
	got, err = r.Exact(ctx, "2.0.0", p, "")
	must(t, err)
	got.Artifact.URL = "mutable"
	dst := filepath.Join(t.TempDir(), "download")
	f, err := got.Download(ctx, dst, DownloadOptions{})
	must(t, err)
	body, err := io.ReadAll(f)
	must(t, err)
	must(t, f.Close())
	if string(body) != string(data) {
		t.Fatalf("download = %q", body)
	}
	must(t, os.Remove(filepath.Join(good, "app.bin")))
	_, err = got.Download(ctx, dst+"-other", DownloadOptions{})
	reason(err, ReasonDigestMismatch)
	clock.Advance(25 * time.Hour)
	_, err = r.Exact(ctx, "2.0.0", p, "")
	reason(err, ReasonBadSignature)
}

func TestVerifyPublished(t *testing.T) {
	dir := t.TempDir()
	data := []byte("release")
	a := artifactFor("app", "app.bin", FormatRaw, data)
	m := manifestOf("app", Release{Version: "2.0.0", Artifacts: []Artifact{a}})
	src := &DirSource{Dir: dir}
	if err := VerifyPublished(t.Context(), m, src); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing artifact = %v", err)
	}
	path := filepath.Join(dir, a.URL)
	must(t, os.WriteFile(path, data, 0o600))
	must(t, VerifyPublished(t.Context(), m, src))
	must(t, os.WriteFile(path, []byte(strings.Repeat("x", len(data)+1)), 0o600))
	if err := VerifyPublished(t.Context(), m, src); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("bad artifact = %v", err)
	}
}

func TestHTTPArtifactURLs(t *testing.T) {
	src := &HTTPSource{URL: "https://releases.example/app/manifest.json"}
	if got := src.ArtifactURLs(Artifact{URL: "app.bin"}); !slices.Equal(got, []string{"https://releases.example/app/app.bin"}) {
		t.Fatalf("artifact URLs = %v", got)
	}
}
