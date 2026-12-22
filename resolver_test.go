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

func testClock() *timeshim.Fake { return timeshim.NewFake(testNow) }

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

// rendezvousSource waits until every source has entered Fetch.
type rendezvousSource struct {
	memSource
	group chan struct{}
}

func (s rendezvousSource) Fetch(ctx context.Context) ([]byte, error) {
	select {
	case s.group <- struct{}{}:
	case <-s.group:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return s.memSource.Fetch(ctx)
}

func TestHighestVerifiedManifest(t *testing.T) {
	key := newTestKey(t)
	clock := timeshim.NewFake(testNow)
	m := sampleManifest()
	old := memSource{doc: mustSign(t, m, key)}
	m.Serial = 9
	fresh := memSource{doc: mustSign(t, m, key)}
	m.Serial = 10
	fake := memSource{doc: mustSign(t, m, newTestKey(t))}
	m.Expires = testNow
	expired := memSource{doc: mustSign(t, m, key)}
	group := make(chan struct{})
	cfg := ResolverConfig{Clock: clock, Product: "app", Trust: key.trust(), SourceGrace: -1, Sources: []Source{
		rendezvousSource{memSource: old, group: group}, resolverSource{fetchErr: io.EOF}, expired, fake, rendezvousSource{memSource: fresh, group: group},
	}}
	r, err := NewResolver(cfg)
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	got, err := r.Exact(ctx, "1.2.0", Platform{}, "")
	must(t, err)
	if got.Serial != 9 {
		t.Fatalf("selected serial %d", got.Serial)
	}
	cfg.Sources = []Source{old, fresh}
	u := Updater{Clock: clock, Product: "app", Current: "1.0.0", Trust: key.trust(), Sources: cfg.Sources, State: testFileState(t, filepath.Join(t.TempDir(), "state")), Journal: testDisk(t, filepath.Join(t.TempDir(), "journal"))}
	var serials []uint64
	u.OnManifest = func(_ context.Context, o *Opened) error { serials = append(serials, o.Manifest.Serial); return nil }
	_, err = u.Check(ctx)
	must(t, err)
	if !slices.Equal(serials, []uint64{9}) {
		t.Fatalf("callbacks %v", serials)
	}
	m = sampleManifest()
	m.Serial = 9
	m.Releases[0].Notes = "different"
	cfg.Sources = []Source{fresh, memSource{doc: mustSign(t, m, key)}}
	conflict, err := NewResolver(cfg)
	must(t, err)
	if _, err = conflict.Exact(ctx, "1.2.0", Platform{}, ""); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("conflicting serial: %v", err)
	}
	// The same resolver remembers the winner even with no State supplied.
	r.config.Sources = []Source{old}
	if _, err = r.Exact(ctx, "1.2.0", Platform{}, ""); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("replay: %v", err)
	}
	clock.Advance(24 * time.Hour)
	if _, err = got.Download(ctx, filepath.Join(t.TempDir(), "file"), DownloadOptions{}); !errors.Is(err, ErrExpiredManifest) {
		t.Fatalf("expired download: %v", err)
	}
}

type resumeMirror struct {
	memSource
	offset int64
}

func (s *resumeMirror) Open(ctx context.Context, a Artifact, offset int64) (io.ReadCloser, int64, error) {
	s.offset = offset
	return s.memSource.Open(ctx, a, offset)
}

func TestPackageMirrorResume(t *testing.T) {
	key := newTestKey(t)
	m := packageManifest()
	a := m.Releases[0].Artifacts[0]
	src := memSource{doc: mustSign(t, m, key), data: map[string][]byte{a.URL: []byte("pac")}}
	mirror := &resumeMirror{memSource: memSource{data: map[string][]byte{a.URL: []byte("package")}}}
	r, err := NewResolver(ResolverConfig{Product: "app", Clock: timeshim.NewFake(testNow), Trust: key.trust(), Sources: []Source{src},
		Mirror: func(source MirrorSource, ref MirrorRef) Source {
			if source != m.Sources[0] || ref != a.Mirror["cache"] {
				t.Fatal("wrong mirror")
			}
			return mirror
		}})
	must(t, err)
	ctx := t.Context()
	p := Platform{OS: a.OS, Arch: a.Arch, Kind: KindAPK}
	res, err := r.Upgrade(ctx, Query{Current: "1.0.0", Grants: []string{"channel:stable", GrantRollout}}, p)
	must(t, err)
	res.Artifact.Attrs.VersionCode = 1
	res.Artifact.SHA256 = zero64
	res.Artifact.Mirror["cache"] = MirrorRef{}
	dst := filepath.Join(t.TempDir(), "output")
	pkg, err := res.DownloadPackage(ctx, dst, DownloadOptions{})
	must(t, err)
	body, err := io.ReadAll(pkg.File)
	must(t, err)
	must(t, pkg.File.Close())
	if mirror.offset != 3 || string(body) != "package" || pkg.Kind != KindAPK || pkg.Attrs != a.Attrs {
		t.Fatalf("download %+v at %d: %q", pkg, mirror.offset, body)
	}
	src.data[a.URL] = []byte("corrupt")
	mirror.data[a.URL] = []byte("another")
	if _, err = res.DownloadPackage(ctx, dst+"2", DownloadOptions{}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("corrupt: %v", err)
	}
}

func TestColdRecovery(t *testing.T) {
	old, cold, next := newTestKey(t), newTestKey(t), newTestKey(t)
	trust := old.trust()
	trust.RecoveryKey = cold.pub
	clock := timeshim.NewFake(testNow)
	m := sampleManifest()
	m.Serial = maxSerial
	src := &memSource{doc: mustSign(t, m, old)}
	statePath := filepath.Join(t.TempDir(), "state")
	cfg := ResolverConfig{Product: m.Product, Trust: trust, Sources: []Source{src}, State: testFileState(t, statePath), Clock: clock}
	r, err := NewResolver(cfg)
	must(t, err)
	ctx := t.Context()
	resolveCurrent := func() (*Resolution, error) { return r.Exact(ctx, "1.2.0", Platform{}, "") }
	cached, err := resolveCurrent()
	must(t, err)
	statement := KeyRotation{Product: m.Product, Generation: 1, Expires: testNow.Add(time.Hour), ReleaseKey: FormatPublicKey(next.pub)}
	forged, err := SignRotation(statement, old.priv)
	must(t, err)
	if err = r.Rotate(ctx, forged); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("compromised release key: %v", err)
	}
	wrong := statement
	wrong.Product = "other"
	data, err := SignRotation(wrong, cold.priv)
	must(t, err)
	if err = r.Rotate(ctx, data); !errors.Is(err, ErrWrongProduct) {
		t.Fatalf("wrong product: %v", err)
	}
	if err = r.Rotate(ctx, mustSign(t, m, cold)); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("cross-context: %v", err)
	}
	data, err = SignRotation(statement, cold.priv)
	must(t, err)
	must(t, r.Rotate(ctx, data))
	if err = r.Rotate(ctx, data); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("replayed recovery: %v", err)
	}
	if _, err = cached.Download(ctx, filepath.Join(t.TempDir(), "output"), DownloadOptions{}); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("cached: %v", err)
	}
	clock.Advance(time.Hour)
	cfg.State = testFileState(t, statePath)
	r, err = NewResolver(cfg)
	must(t, err)
	if err = r.Rotate(ctx, data); !errors.Is(err, ErrExpiredManifest) {
		t.Fatalf("expired rotation: %v", err)
	}
	if _, err = resolveCurrent(); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("revoked after restart: %v", err)
	}
	m.Generation = 1
	src.doc = mustSign(t, m, old)
	if _, err = resolveCurrent(); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("new forgery: %v", err)
	}
	m.Serial = 1
	for _, signer := range []testKey{next, cold} {
		src.doc = mustSign(t, m, signer)
		_, err = resolveCurrent()
		must(t, err)
	}
	src.doc = mustSign(t, sampleManifest(), cold)
	if _, err = resolveCurrent(); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("cold replay: %v", err)
	}
}

func TestUpdaterRecovery(t *testing.T) {
	ctx := t.Context()
	m := manifestOf("app", dataRel("2.0.0"))
	dir := t.TempDir()
	u := memUpdater(t, dir, m, "1.0.0")
	cold, next := newTestKey(t), newTestKey(t)
	u.Trust.RecoveryKey = cold.pub
	old := check(t, u)
	data, err := SignRotation(KeyRotation{Product: "app", Generation: 1, Expires: testNow.Add(time.Hour), ReleaseKey: FormatPublicKey(next.pub)}, cold.priv)
	must(t, err)
	must(t, u.Rotate(ctx, data))
	if err = u.Apply(ctx, old, Operation{}); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("revoked plan: %v", err)
	}
	if _, err = u.Check(ctx); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("old manifest: %v", err)
	}
	m.Generation = 1
	u.Sources = []Source{memSource{doc: mustSign(t, m, next), data: memData(m)}}
	current := check(t, u)
	if !slices.Equal(current.KeyIDs, []string{KeyID(next.pub)}) {
		t.Fatalf("new signers: %v", current.KeyIDs)
	}
	m.Serial++
	u.Sources = []Source{memSource{doc: mustSign(t, m, next), data: memData(m)}}
	u.State = readOnlyState{u.State}
	plan, err := u.Check(ctx)
	must(t, err)
	if len(plan.Warnings) == 0 || plan.Candidate != nil {
		t.Fatal("offered update without saving serial")
	}
}

type fetchSource struct {
	memSource
	fetch func(context.Context) ([]byte, error)
}

func (s fetchSource) Fetch(ctx context.Context) ([]byte, error) { return s.fetch(ctx) }

func TestSourceGrace(t *testing.T) {
	for _, grace := range []time.Duration{0, 3 * time.Second} {
		t.Run(grace.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			clock := timeshim.NewFake(testNow)
			key := newTestKey(t)
			want := grace
			if want == 0 {
				want = 2 * time.Second
			}
			var joined bool
			slow := fetchSource{fetch: func(child context.Context) ([]byte, error) {
				if err := clock.WaitDeadline(child, testNow.Add(want)); err != nil {
					return nil, err
				}
				clock.Advance(want)
				<-child.Done()
				joined = true
				return nil, child.Err()
			}}
			r, err := NewResolver(ResolverConfig{Product: "app", Clock: clock, Trust: key.trust(), SourceGrace: grace, Sources: []Source{slow, memSource{doc: mustSign(t, sampleManifest(), key)}}})
			must(t, err)
			_, err = r.Exact(ctx, "1.2.0", Platform{}, "")
			must(t, err)
			if !joined || clock.Pending() != 0 || !clock.Now().Equal(testNow.Add(want)) {
				t.Fatal("grace timeout did not cancel and join")
			}
		})
	}
}

func TestSequentialSources(t *testing.T) {
	key := newTestKey(t)
	m := sampleManifest()
	stale := memSource{doc: mustSign(t, m, key)}
	m.Serial = 2
	fresh := memSource{doc: mustSign(t, m, key)}
	calls := 0
	last := fetchSource{fetch: func(context.Context) ([]byte, error) { calls++; return nil, io.EOF }}
	cfg := ResolverConfig{Product: "app", Clock: timeshim.NewFake(testNow), Trust: key.trust(), SequentialSources: true, Sources: []Source{resolverSource{fetchErr: io.EOF}, stale, fresh, last}}
	r, err := NewResolver(cfg)
	must(t, err)
	ctx := t.Context()
	got, err := r.Exact(ctx, "1.2.0", Platform{}, "")
	must(t, err)
	if got.Serial != 1 || calls != 0 {
		t.Fatalf("first answer %d, calls %d", got.Serial, calls)
	}
	cfg.MinSerial = 2
	r, err = NewResolver(cfg)
	must(t, err)
	got, err = r.Exact(ctx, "1.2.0", Platform{}, "")
	must(t, err)
	if got.Serial != 2 || calls != 0 {
		t.Fatalf("fallback %d, calls %d", got.Serial, calls)
	}
}

func TestUnsupportedSerialFloor(t *testing.T) {
	key := newTestKey(t)
	m := sampleManifest()
	old := memSource{doc: mustSign(t, m, key)}
	m.Serial = 5
	m.Requires = []string{"future"}
	high := memSource{doc: mustSign(t, m, key)}
	state := testFileState(t, filepath.Join(t.TempDir(), "state"))
	cfg := ResolverConfig{Product: "app", Clock: timeshim.NewFake(testNow), Trust: key.trust(), State: state, Sources: []Source{old, high}}
	r, err := NewResolver(cfg)
	must(t, err)
	ctx := t.Context()
	if _, err = r.Exact(ctx, "1.2.0", Platform{}, ""); !errors.Is(err, ErrClientTooOld) || !errors.Is(err, ErrUnsupportedManifest) {
		t.Fatalf("unsupported: %v", err)
	}
	d, err := state.Load(ctx)
	must(t, err)
	if d.Serial != 5 || d.Hash == "" {
		t.Fatalf("state %+v", d)
	}
	u := Updater{Product: "app", Current: "1.0.0", Trust: key.trust(), Clock: cfg.Clock, Sources: []Source{old}, State: state}
	if _, err = u.Check(ctx); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("replay: %v", err)
	}
	u.Sources = cfg.Sources
	u.OnManifest = func(context.Context, *Opened) error { t.Fatal("unsupported manifest reached policy"); return nil }
	if _, err = u.Check(ctx); !errors.Is(err, ErrClientTooOld) {
		t.Fatalf("updater: %v", err)
	}
	_, err = r.Upgrade(ctx, Query{Current: "1.0.0", Capabilities: []string{"future"}}, Platform{})
	must(t, err)
}
