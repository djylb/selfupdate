package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/djylb/timeshim"
)

// Platform is the platform of an artifact. A zero Kind selects the first
// usable file or archive. Request images and packages by explicit kind.
type Platform struct {
	OS, Arch, Variant string
	Kind              ArtifactKind
}

func (q *Query) platform() Platform {
	return Platform{OS: q.OS, Arch: q.Arch, Variant: q.Variant, Kind: q.Kind}
}

// ResolverConfig supplies the ordered sources and policy for a Resolver.
type ResolverConfig struct {
	// State persists the highest serial and recovery across restarts. Nil
	// remembers serials in memory for this resolver and disables Rotate. Use
	// a file of its own for each product.
	State State
	// MirrorClient fetches artifacts from the mirrors a signed manifest
	// lists. Nil leaves the mirrors out.
	MirrorClient *http.Client
	Clock        timeshim.Clock
	Product      string
	Sources      []Source
	Trust        Trust
	MinSerial    uint64
	// SourceGrace bounds the wait for other sources after a valid answer.
	// Zero means two seconds. A negative duration waits for all sources.
	SourceGrace time.Duration
	// SequentialSources queries in order and stops at the first verified,
	// current manifest, even if it requires a newer client. This tells fewer
	// servers about the check, but can miss a newer manifest at a later
	// source.
	SequentialSources bool
}

// Resolver verifies signed manifests and resolves their artifacts. A Resolver
// can be used concurrently when its sources and clock support concurrent use.
//
// It asks all sources at once and takes the valid manifest with the highest
// serial; between equal ones the first source wins, and two different
// manifests with one serial are an ErrStaleManifest. The artifact comes from
// the winning source, then the others in order, then the mirrors; a partial
// download goes on at the next one. The serial is kept even if the manifest
// offers nothing. A manifest that needs a newer client gives
// ErrClientTooOld, and an older one is not taken instead.
type Resolver struct {
	config              ResolverConfig
	state               State
	insecureAcceptStale bool
}

// ErrInvalid reports invalid resolver configuration.
var ErrInvalid = errors.New("selfupdate: invalid configuration")

// ErrClientTooOld indicates that a verified manifest raised the serial
// floor but requires capabilities the client lacks.
var ErrClientTooOld = errors.New("selfupdate: a newer client is required")

// ErrNoUpgrade means the upgrade policy offers no next release.
var ErrNoUpgrade = errors.New("selfupdate: no upgrade available")

// NewResolver constructs a resolver. A nil clock uses the system clock.
func NewResolver(c ResolverConfig) (*Resolver, error) {
	if c.Product == "" || len(c.Sources) == 0 || slices.Contains(c.Sources, nil) {
		return nil, fmt.Errorf("%w: resolver requires a product and sources", ErrInvalid)
	}
	st := c.State
	if st == nil {
		st = &resolverState{}
	}
	if c.Trust.RecoveryKey != nil {
		if err := c.Trust.checkRecovery(); err != nil {
			return nil, err
		}
		c.Trust.RecoveryKey = slices.Clone(c.Trust.RecoveryKey)
	}
	c.Sources = slices.Clone(c.Sources)
	c.Trust.Keys = slices.Clone(c.Trust.Keys)
	for i := range c.Trust.Keys {
		c.Trust.Keys[i].Public = slices.Clone(c.Trust.Keys[i].Public)
	}
	return &Resolver{config: c, state: st}, nil
}

// ResolveReason classifies a release resolution failure.
type ResolveReason int

const (
	// ReasonUnreachable means no configured source supplied a manifest.
	ReasonUnreachable ResolveReason = iota
	// ReasonBadSignature means a manifest failed validation or trust checks.
	ReasonBadSignature
	// ReasonNoVersion means the requested version is absent.
	ReasonNoVersion
	// ReasonNoPlatform means no usable artifact matches the platform.
	ReasonNoPlatform
	// ReasonDigestMismatch means a downloaded artifact failed verification.
	ReasonDigestMismatch
)

// ResolveError describes a failure in resolving or fetching a release.
type ResolveError struct {
	Err    error
	Source string
	Reason ResolveReason
}

func (e *ResolveError) Error() string {
	if e.Source != "" {
		return fmt.Sprintf("selfupdate: resolve from %s: %v", e.Source, e.Err)
	}
	return fmt.Sprintf("selfupdate: resolve: %v", e.Err)
}

// Unwrap returns the underlying failure.
func (e *ResolveError) Unwrap() error { return e.Err }

// Resolution describes a selected release and its pinned artifact.
type Resolution struct {
	resolver   *Resolver
	expires    time.Time
	generation uint64
	serial     uint64
	Opened     *Opened
	Release    Release
	// URLs lists source locations in download order, or the sole digest
	// reference of an image. A source without URL discovery can still
	// serve the artifact through Download.
	URLs     []string
	sources  []Source
	Artifact Artifact
	artifact Artifact
	Serial   uint64
}

// Exact selects a version by equality. An empty name selects the product's
// namesake artifact. Only explicitly listed versions are eligible.
func (r *Resolver) Exact(ctx context.Context, version string, p Platform, name string) (*Resolution, error) {
	v, err := ParseVersion(version)
	if err != nil {
		return nil, fmt.Errorf("%w: version %q: %w", ErrInvalid, version, err)
	}
	if name == "" {
		name = r.config.Product
	}
	opened, source, err := r.open(ctx, LibraryCapabilities(), nil)
	if err != nil {
		return nil, err
	}
	rel := findRelease(opened.Manifest, v)
	if rel == nil {
		return nil, noVersion(version)
	}
	a, _ := selectArtifact(rel, name, p, toSet(LibraryCapabilities()))
	if a == nil {
		return nil, noPlatform(version, p)
	}
	return r.resolution(opened, source, rel, a), nil
}

// Upgrade uses the manifest's upgrade rules. It returns ErrNoUpgrade when
// the rules offer no upgrade. Query.Target requests a version, including a specific
// rollback when the corresponding downgrade grant is set.
func (r *Resolver) Upgrade(ctx context.Context, q Query, p Platform) (*Resolution, error) {
	opened, source, err := r.open(ctx, q.Capabilities, nil)
	if err != nil {
		return nil, err
	}
	if q.Target != "" {
		v, versionErr := ParseVersion(q.Target)
		if versionErr != nil {
			return nil, fmt.Errorf("%w: target version %q: %w", ErrInvalid, q.Target, versionErr)
		}
		rel := findRelease(opened.Manifest, v)
		if rel == nil {
			return nil, noVersion(q.Target)
		}
		name := q.Name
		if name == "" {
			name = r.config.Product
		}
		if !slices.ContainsFunc(rel.Artifacts, func(a Artifact) bool { return a.matches(name, p) }) {
			return nil, noPlatform(q.Target, p)
		}
	}
	route, err := r.upgrade(opened, q, p)
	if err != nil {
		return nil, err
	}
	if route.Artifact == nil {
		return nil, ErrNoUpgrade
	}
	return r.resolution(opened, source, route.Next, route.Artifact), nil
}

func (r *Resolver) upgrade(opened *Opened, q Query, p Platform) (*Route, error) {
	if q.Name == "" {
		q.Name = r.config.Product
	}
	q.OS, q.Arch, q.Variant, q.Kind = p.OS, p.Arch, p.Variant, p.Kind
	return Resolve(opened.Manifest, q)
}

func findRelease(m *Manifest, v Version) *Release {
	version := v.String()
	for i := range m.Releases {
		r := &m.Releases[i]
		if sameVersion(r.Version, version) {
			return r
		}
	}
	return nil
}

func noVersion(v string) error {
	return &ResolveError{Reason: ReasonNoVersion, Err: fmt.Errorf("version %q is absent", v)}
}

func noPlatform(v string, p Platform) error {
	return &ResolveError{Reason: ReasonNoPlatform, Err: fmt.Errorf("version %q has no usable artifact for %s/%s/%s (kind %q)", v, p.OS, p.Arch, p.Variant, p.Kind)}
}

// resolverState is private to one resolver. Only internal state mutations
// run under the mutex. Source operations and hooks run outside it.
type resolverState struct {
	data StateData
	mu   sync.Mutex
}

func (s *resolverState) Load(context.Context) (StateData, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data, nil
}

func (s *resolverState) Update(_ context.Context, fn func(*StateData) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.data
	if err := fn(&d); err != nil {
		return err
	}
	s.data = d
	return nil
}

type fetchResult struct {
	err   error
	data  []byte
	index int
}

// The caller verifies responses as they arrive. Joining the workers on
// every exit also keeps callbacks and state writes outside their lifetime.
func (r *Resolver) fetchManifests(ctx context.Context, consider func(fetchResult) bool) {
	sources := r.config.Sources
	if r.config.SequentialSources || len(sources) == 1 {
		for i, src := range sources {
			if ctx.Err() != nil {
				return
			}
			data, err := src.Fetch(ctx)
			if consider(fetchResult{data: data, err: err, index: i}) {
				return
			}
		}
		return
	}
	child, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	results := make(chan fetchResult, len(sources))
	for i, src := range sources {
		workers.Go(func() {
			data, err := src.Fetch(child)
			results <- fetchResult{data: data, err: err, index: i}
		})
	}
	grace := r.config.SourceGrace
	if grace == 0 {
		grace = 2 * time.Second
	}
	var timer *timeshim.ChanTimer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	var deadline <-chan time.Time
	for remaining := len(sources); remaining > 0; remaining-- {
		select {
		case <-ctx.Done():
			return
		case <-deadline:
			return
		case result := <-results:
			if consider(result) && remaining > 1 && deadline == nil && grace > 0 {
				timer = timeshim.NewTimer(timeshim.Or(r.config.Clock), grace)
				deadline = timer.C
			}
		}
	}
}

func (r *Resolver) now() time.Time { return timeshim.Or(r.config.Clock).Now() }

func (r *Resolver) open(ctx context.Context, caps []string, accept func(*Opened) error) (*Opened, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	d, err := r.state.Load(ctx)
	if err != nil {
		return nil, 0, err
	}
	trust, err := d.EffectiveTrust(r.config.Product, r.config.Trust)
	if err != nil {
		return nil, 0, err
	}
	var best *Opened
	primary := 0
	conflict := false
	reason := ReasonUnreachable
	var source string
	errs := make([]error, len(r.config.Sources))
	r.fetchManifests(ctx, func(result fetchResult) bool {
		i := result.index
		if result.err != nil {
			errs[i] = fmt.Errorf("source %d: %w", i+1, result.err)
			return false
		}
		opened, openErr := OpenManifest(result.data, trust, r.now())
		if openErr == nil {
			openErr = r.checkManifest(opened, &d)
		}
		if openErr != nil {
			reason = ReasonBadSignature
			source = fmt.Sprintf("source %d", i+1)
			errs[i] = fmt.Errorf("%s: %w", source, openErr)
			return false
		}
		switch {
		case best == nil || opened.Manifest.Serial > best.Manifest.Serial:
			best, primary, conflict = opened, i, false
		case opened.Manifest.Serial == best.Manifest.Serial:
			conflict = conflict || opened.Hash != best.Hash
			if i < primary {
				best, primary = opened, i
			}
		}
		return true
	})
	if err = ctx.Err(); err != nil {
		return nil, 0, err
	}
	if best == nil {
		return nil, 0, &ResolveError{Reason: reason, Source: source, Err: errors.Join(errs...)}
	}
	if conflict {
		return nil, 0, fmt.Errorf("%w: conflicting payloads for serial %d", ErrStaleManifest, best.Manifest.Serial)
	}
	if !trust.InsecureAcceptExpired && !r.now().Before(best.Manifest.Expires) {
		return nil, 0, ErrExpiredManifest
	}
	// A verified but unsupported manifest is evidence of a newer serial.
	// Do not use its release rules or invoke policy hooks.
	capabilities := toSet(caps, LibraryCapabilities())
	missing := slices.IndexFunc(best.Manifest.Requires, func(c string) bool { return !capabilities[c] })
	if missing < 0 && accept != nil {
		err = accept(best)
	} else if len(best.KeyIDs) > 0 && !r.insecureAcceptStale {
		err = r.state.Update(ctx, func(state *StateData) error { return state.accept(best, r.config.Trust) })
	}
	if err != nil {
		return nil, 0, err
	}
	if missing >= 0 {
		return nil, 0, fmt.Errorf("%w: %w: %s", ErrClientTooOld, ErrUnsupportedManifest, best.Manifest.Requires[missing])
	}
	return best, primary, nil
}

func (r *Resolver) checkManifest(o *Opened, state *StateData) error {
	m := o.Manifest
	if m.Product != r.config.Product {
		return fmt.Errorf("%w: %q", ErrWrongProduct, m.Product)
	}
	if m.Generation == r.config.Trust.Generation && m.Serial < r.config.MinSerial {
		return fmt.Errorf("%w: serial %d, below %d", ErrStaleManifest, m.Serial, r.config.MinSerial)
	}
	if r.insecureAcceptStale || len(o.KeyIDs) == 0 {
		return nil
	}
	probe := *state
	return probe.accept(o, r.config.Trust)
}

func (r *Resolver) resolution(opened *Opened, primary int, rel *Release, a *Artifact) *Resolution {
	result := &Resolution{
		resolver: r, expires: opened.Manifest.Expires, generation: opened.Manifest.Generation, serial: opened.Manifest.Serial,
		Opened: opened, Serial: opened.Manifest.Serial, Release: *rel, Artifact: a.clone(), artifact: a.clone(),
	}
	if a.Kind == KindImage {
		result.URLs = []string{a.Image + "@" + a.Digest()}
		return result
	}
	result.sources = append(result.sources, r.config.Sources[primary])
	for i, src := range r.config.Sources {
		if i != primary {
			result.sources = append(result.sources, src)
		}
	}
	if client := r.config.MirrorClient; client != nil && len(opened.KeyIDs) > 0 {
		for _, m := range a.Mirrors {
			result.sources = append(result.sources, m.Source(client))
		}
	}
	for _, src := range result.sources {
		if loc, ok := src.(interface{ ArtifactURLs(a Artifact) []string }); ok {
			result.URLs = append(result.URLs, loc.ArtifactURLs(a.clone())...)
		}
	}
	if len(result.URLs) == 0 {
		result.URLs = []string{a.URL}
	}
	return result
}

// VerifiedPackage binds the checked file to the signed package identity.
// The caller closes File and verifies the platform signature before use.
type VerifiedPackage struct {
	File  *os.File
	Kind  ArtifactKind
	Attrs PackageAttrs
}

// DownloadPackage returns the signed attributes together with the verified
// file. With Unpacked pins it creates dst exclusively and returns the
// verified gzip output. Otherwise dst holds the resumable transfer.
// Changes to the public resolution fields cannot affect either.
func (r *Resolution) DownloadPackage(ctx context.Context, dst string, opts DownloadOptions) (*VerifiedPackage, error) {
	var f *os.File
	var err error
	if r.artifact.Unpacked == nil {
		f, err = r.Download(ctx, dst, opts)
	} else {
		f, err = r.unpack(ctx, dst, opts)
	}
	if err != nil {
		return nil, err
	}
	return &VerifiedPackage{File: f, Kind: r.artifact.Kind, Attrs: r.artifact.Attrs}, nil
}

func (r *Resolution) fresh(ctx context.Context) error {
	c := &r.resolver.config
	if !c.Trust.InsecureAcceptExpired && !r.resolver.now().Before(r.expires) {
		return ErrExpiredManifest
	}
	d, err := r.resolver.state.Load(ctx)
	if err != nil {
		return err
	}
	if d.generation() > r.generation || (!r.resolver.insecureAcceptStale && !c.Trust.InsecureSkipSignature && d.generation() == r.generation && d.Serial > r.serial) {
		return ErrStaleManifest
	}
	return nil
}

// Download fetches the selected artifact, trying sources in order and
// verifying its size and digests before returning the open file.
func (r *Resolution) Download(ctx context.Context, dst string, opts DownloadOptions) (*os.File, error) {
	if len(r.sources) == 0 {
		return nil, fmt.Errorf("%w: resolution has no downloadable artifact", ErrInvalid)
	}
	if err := r.fresh(ctx); err != nil {
		return nil, err
	}
	var errs []error
	reason := ReasonUnreachable
	for i, src := range r.sources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := Download(ctx, src, r.artifact.clone(), dst, opts)
		if err == nil {
			if err = r.fresh(ctx); err != nil {
				closeQuietly(f)
				return nil, err
			}
			return f, nil
		}
		if errors.Is(err, ErrDigestMismatch) {
			reason = ReasonDigestMismatch
		}
		errs = append(errs, fmt.Errorf("source %d: %w", i+1, err))
	}
	return nil, &ResolveError{Reason: reason, Err: errors.Join(errs...)}
}

// VerifyPublished verifies every artifact in m against content available from
// src. For an image, src must return the registry manifest bytes identified
// by the digest reference supplied as Artifact.URL.
func VerifyPublished(ctx context.Context, m *Manifest, src Source) error {
	if m == nil || src == nil {
		return fmt.Errorf("%w: missing manifest or source", ErrInvalid)
	}
	if err := m.validate(); err != nil {
		return err
	}
	for i := range m.Releases {
		rel := &m.Releases[i]
		for j := range rel.Artifacts {
			a := rel.Artifacts[j].clone()
			if a.Kind == KindImage {
				a.URL = a.Image + "@" + a.Digest()
			}
			if err := verifyPublishedArtifact(ctx, src, &a); err != nil {
				return fmt.Errorf("selfupdate: release %s artifact %s: %w", rel.Version, a.Name, err)
			}
		}
	}
	return nil
}

// VerifyMirrors downloads every artifact in m from each of its mirrors and
// verifies it. A nil client means [http.DefaultClient].
func VerifyMirrors(ctx context.Context, m *Manifest, client *http.Client) error {
	if m == nil {
		return fmt.Errorf("%w: missing manifest", ErrInvalid)
	}
	if err := m.validate(); err != nil {
		return err
	}
	for i := range m.Releases {
		rel := &m.Releases[i]
		for j := range rel.Artifacts {
			a := rel.Artifacts[j].clone()
			for _, mirror := range a.Mirrors {
				if err := verifyPublishedArtifact(ctx, mirror.Source(client), &a); err != nil {
					return fmt.Errorf("selfupdate: release %s artifact %s at mirror %s: %w", rel.Version, a.Name, mirror.URL, err)
				}
			}
		}
	}
	return nil
}

func verifyPublishedArtifact(ctx context.Context, src Source, a *Artifact) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	data, start, err := src.Open(ctx, *a, 0)
	if err != nil {
		return err
	}
	defer closeQuietly(data)
	if start != 0 {
		return fmt.Errorf("%w: artifact starts at %d", ErrDigestMismatch, start)
	}
	return verifyStream(ctx, data, io.Discard, a)
}

func verifyStream(ctx context.Context, data io.Reader, dst io.Writer, a *Artifact) error {
	h := newHasher(*a)
	n, err := io.Copy(io.MultiWriter(dst, h), downloadInput(ctx, data, a.Size))
	if err != nil {
		return err
	}
	if err := a.compare(n, h.sum()); err != nil {
		return err
	}
	var extra [1]byte
	if n, readErr := io.ReadFull(data, extra[:]); n != 0 {
		return fmt.Errorf("%w: artifact has data beyond its declared size", ErrDigestMismatch)
	} else if !errors.Is(readErr, io.EOF) {
		return readErr
	}
	return nil
}
