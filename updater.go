package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/djylb/lifecycle/backoff"
	"github.com/djylb/timeshim"
)

// Errors returned by [Updater].
var (
	ErrPendingRestart = errors.New("selfupdate: release is installed and awaits a restart")
	ErrWrongProduct   = errors.New("selfupdate: manifest is for another product")
	ErrRefused        = errors.New("selfupdate: update refused by policy")
	ErrNotChecked     = errors.New("selfupdate: candidate did not come from Check of this updater")
	ErrStaleManifest  = errors.New("selfupdate: manifest older than one seen before")
)

// File selects one file or directory of an artifact and where to install
// it.
type File struct {
	// Member names the file inside an archive artifact; see [Member].
	// With Dir it is the directory prefix to install, empty for the whole
	// archive.
	Member string
	// Target is the installed path. A relative path is relative to the
	// directory of the executable.
	Target string
	// Mode is used when Target does not exist yet; an existing target
	// keeps its own permissions. Zero means 0o644. Ignored with Dir.
	Mode fs.FileMode
	// Dir installs the tree under Member as the directory Target, replaced
	// as a whole (see [ExtractDir]). On Windows no file in the old tree may
	// be open while it is replaced.
	Dir bool
}

// Candidate is a release chosen by [Updater.Check]. Its exported fields
// describe it; changing them does not change what [Updater.Apply] installs.
type Candidate struct {
	// Published is the publication time of the manifest.
	Published  time.Time
	from       *Updater
	resolution *Resolution
	// Product, Version and Current identify the release and the version
	// being replaced.
	Product, Version, Current string
	// MinPeerVersion is the signed compatibility hint.
	MinPeerVersion string
	// Notes is the release notes.
	Notes string
	// Channels and Labels come from the release.
	Channels, Labels []string
	// KeyIDs lists the trusted keys that signed the manifest.
	KeyIDs []string
	// Attrs comes from the release, for [Updater].FilesFor.
	Attrs []byte
	// Artifact is a copy of the artifact to install.
	Artifact Artifact
	artifact Artifact
	// Downgrade is set when Version is older than Current, and Reinstall when
	// it is the same.
	Downgrade, Reinstall bool
}

// Plan is the answer of [Updater.Check].
type Plan struct {
	// Route says where the installation can go and why.
	Route *Route
	// Candidate is what to install now, nil if nothing.
	Candidate *Candidate
	// Warnings lists problems that did not stop the check, such as a state
	// that cannot be written.
	Warnings []error
}

// ActionResult says how an [Action] ended.
type ActionResult int

const (
	// ActionDone means the action finished the update.
	ActionDone ActionResult = iota
	// ActionHandedOff means another process took over and its result is not
	// known yet. No update starts until [ConfirmHandoff] or
	// [Updater].HandoffTimeout, which counts as a failure.
	ActionHandedOff
)

// ActionContext is what an [ActionFunc] gets.
type ActionContext struct {
	// Candidate describes the release.
	Candidate *Candidate
	// Artifact is the verified artifact, for reading with [Extract] and the
	// like. It is only valid during the call: an installer must copy what it
	// keeps.
	Artifact io.ReaderAt
	// Params is the action's data from the manifest.
	Params []byte
	// StateSnapshot is the state, for [ImportState] in a new layout.
	StateSnapshot []byte
}

// ActionFunc installs an artifact in a way of the program's own, such as by
// running a verified installer. An error stops the update; one that wraps
// [ErrUpgradeFromRejected] is remembered. There is no journal behind an action:
// atomicity and rollback are up to it.
type ActionFunc func(ctx context.Context, a ActionContext) (ActionResult, error)

// Updater checks for, downloads, verifies and installs updates. The
// fields configure it; set them before first use and do not change them
// while a method runs. Methods may run concurrently: an update in flight
// holds the journal, so a second one fails with [ErrBusy].
//
// The typical program calls [Journal.Startup] on the updater's journal
// ([ExecutableJournal] unless Journal is set) first thing, passes the result to
// [Updater.RecordOutcome], commits after a health check when the status is
// pending, and from time to time calls [Updater.Update] and restarts.
type Updater struct {
	// MirrorClient fetches artifacts from the mirrors a signed manifest
	// lists. Nil leaves the mirrors out.
	MirrorClient *http.Client
	// SourceGrace bounds the wait after the first verified manifest.
	// Zero means two seconds. Negative waits for all sources.
	SourceGrace time.Duration
	// Sources are queried concurrently by default.
	// Artifacts are tried in order, starting with the winning source.
	Sources []Source
	// State remembers the serial, the rollout place and failures. Nil means
	// a [FileState] next to the journal.
	State State
	// OnManifest, when set, sees every manifest that passed verification,
	// before a release is chosen, and may stop the check by returning an
	// error. It runs on the calling goroutine with no lock held.
	OnManifest func(ctx context.Context, o *Opened) error
	// Authorize, when set, sees each candidate and may refuse it by
	// returning an error. It runs on the calling goroutine with no lock
	// held. Use it for dynamic decisions, such as waiting for a background
	// migration, or to allow only some signers.
	Authorize func(ctx context.Context, c *Candidate) error
	// Progress observes downloads; may be nil.
	Progress ProgressFunc
	// Clock supplies the current time and timers. Nil uses the system clock.
	Clock timeshim.Clock
	// FailureBackoff gives the wait after a failure in a row, starting at 1.
	// Nil means one hour, times four for each repeat, at most seven days.
	FailureBackoff func(failures int) time.Duration
	// FilesFor, when set, selects the files per candidate, for layouts that
	// change between releases, instead of Files. The paths stay in compiled
	// code; attrs and capabilities only choose among them.
	FilesFor func(c *Candidate) ([]File, error)
	// Actions registers ways to install artifacts besides replacing files.
	// One action runs at a time per journal. The handoff is recorded before
	// it starts, so an installer that ends the program is not started twice.
	// After ActionDone the update waits for a restart like a replaced file.
	Actions map[string]ActionFunc
	// Facts holds the facts of this installation; see [Query].
	Facts map[string][]string
	// Trust is the signature policy. Its zero value rejects everything.
	Trust Trust
	// Journal records the updates. A zero Path means [ExecutableJournal]
	// (next to Executable, if set). Give an updater of data files its own
	// journal, such as [JournalFor] the data file, so that its updates do
	// not wait for the program's pending update. Call [Journal.Startup]
	// on this journal.
	Journal Journal
	// Product must equal the product named in the manifest. Required.
	Product string
	// Name is the artifact name to install; empty means Product.
	Name string
	// Current is the running version. Required: without it no release
	// can be judged newer.
	Current string
	// Platform selects the artifact. Empty OS and Arch use the running system.
	Platform Platform
	// Executable is the program file; empty means [os.Executable] with
	// symlinks resolved.
	Executable string
	// DownloadDir keeps downloads so that an interrupted one resumes on
	// the next attempt; updaters sharing it take turns per artifact. Empty
	// means a temporary directory per call, which is removed afterwards.
	DownloadDir string
	// Target asks for a specific version; see [Query].
	Target string
	// Grants lists what this run accepts; see [Query]. A background check
	// typically has none, a user asking for an update "user" and "rollout".
	Grants []string
	// Capabilities lists what the running program can do beyond
	// [LibraryCapabilities]; registered Actions count by themselves.
	Capabilities []string
	// LocalRules holds the program's own rules; see [Query].
	LocalRules []Rule
	// Files selects what to install. Empty means one file: the executable,
	// taken from the archive member named like the executable (with
	// ".exe" for windows), created with mode 0o755. Several entries may
	// install the same member at different targets.
	Files []File
	// Extract bounds and observes archive extraction.
	Extract ExtractOptions
	// MinSerial rejects manifests below it, compiled in to cover a lost state
	// and the first run.
	MinSerial uint64
	// MaxArtifactSize bounds the artifact size. Zero means 1 GiB.
	MaxArtifactSize int64
	// HandoffTimeout is how long a handed-off update may stay unconfirmed.
	// Zero means one hour.
	HandoffTimeout time.Duration
	// Verify, when set, runs after the artifact was downloaded, verified
	// and unpacked, and before anything is replaced; an error stops the
	// update and removes the staged files. An error wrapping
	// [ErrUpgradeFromRejected] (see [CheckUpgradeFrom]) is remembered, and
	// [Updater.Update] goes on with the next way. staged holds the unpacked
	// file or directory of each entry of Files, in order (the executable alone
	// when Files is empty; nothing for an action, which unpacks by itself).
	// artifact is the verified artifact, open for reading other members, for
	// example with [Extract]; its size and format are those of c.Artifact. Use
	// it to check that a new executable starts on this system before it
	// replaces the old one. It also runs with DryRun and runs on the calling
	// goroutine with no lock held.
	Verify func(ctx context.Context, c *Candidate, staged []string, artifact io.ReaderAt) error
	// DryRun makes Apply and Install stop after downloading, verifying and
	// staging: nothing is replaced and the staged files are removed.
	DryRun bool
	// InsecureNoState runs without a state: replays of older manifests are
	// not detected, failures are forgotten and rollouts stay closed.
	InsecureNoState bool
	// InsecureAcceptStale accepts manifests older than one seen before, for
	// recovering by hand.
	InsecureAcceptStale bool
	// SequentialSources stops after the first current, verified manifest.
	// Fewer servers learn of the check, but a newer manifest at a later
	// source can be missed.
	SequentialSources bool
}

func (u *Updater) now() time.Time {
	return timeshim.Or(u.Clock).Now()
}

func (u *Updater) platform() Platform {
	p := u.Platform
	if p.OS == "" {
		p.OS = runtime.GOOS
	}
	if p.Arch == "" {
		p.Arch = runtime.GOARCH
	}
	return p
}

func (u *Updater) name() string {
	if u.Name != "" {
		return u.Name
	}
	return u.Product
}

// journal resolves the journal the updater records in.
func (u *Updater) journal() (Journal, error) {
	j := u.Journal
	if j.Clock == nil {
		j.Clock = u.Clock
	}
	if !j.osPaths() && j.Path == "" {
		return Journal{}, errors.New("selfupdate: journal path required with a custom filesystem")
	}
	if j.Path != "" {
		return j, nil
	}
	exe, err := executable(u.Executable)
	if err != nil {
		return Journal{}, err
	}
	j.Path = JournalFor(exe).Path
	return j, nil
}

func (u *Updater) state() (State, error) {
	if u.InsecureNoState {
		return nil, nil //nolint:nilnil // a nil State means the caller opted out of state
	}
	if u.State != nil {
		return u.State, nil
	}
	j, err := u.journal()
	if err != nil {
		return nil, err
	}
	j.Path = defaultStatePath(j)
	return fileState{journal: j}, nil
}

// fetchState advances replay protection and loads routing state for a
// manifest accepted by the resolver.
func (u *Updater) fetchState(ctx context.Context, opened *Opened, plan *Plan) (StateData, error) {
	m := opened.Manifest
	var state StateData
	st, err := u.state()
	if err != nil {
		return state, err
	}
	if st == nil {
		return state, nil
	}
	// A manifest that was not signed is no evidence of anything: never let it
	// move what later manifests are compared with.
	if len(opened.KeyIDs) > 0 && !u.InsecureAcceptStale {
		err = st.Update(ctx, func(d *StateData) error {
			if aerr := d.accept(opened, u.Trust); aerr != nil {
				return aerr
			}
			d.ensureInstallID()
			u.prune(d, m)
			state = *d
			return nil
		})
		if err == nil || errors.Is(err, ErrStaleManifest) || ctx.Err() != nil {
			return state, err
		}
		plan.Warnings = append(plan.Warnings, fmt.Errorf("selfupdate: state not saved: %w", err))
	}
	d, err := st.Load(ctx)
	if err != nil {
		return state, fmt.Errorf("selfupdate: state not read: %w", err)
	}
	if len(opened.KeyIDs) > 0 && !u.InsecureAcceptStale {
		probe := d
		if err := probe.accept(opened, u.Trust); err != nil {
			return state, err
		}
	}
	state = d
	return state, nil
}

// prune drops records that lost their meaning: failures of artifacts the
// manifest no longer lists, and downgrades it no longer offers. A failure of
// another source version stays: that version may be running again after a
// rollback, and matching compares the source anyway.
func (u *Updater) prune(d *StateData, m *Manifest) {
	digests := map[string]bool{}
	for i := range m.Releases {
		for j := range m.Releases[i].Artifacts {
			digests[m.Releases[i].Artifacts[j].Digest()] = true
		}
	}
	d.Failed = slices.DeleteFunc(d.Failed, func(f FailedEdge) bool { return !digests[f.Digest] })
	d.Downgraded = slices.DeleteFunc(d.Downgraded, func(x string) bool { return !offersDowngradeFrom(m, x) })
}

func offersDowngradeFrom(m *Manifest, version string) bool {
	v, err := ParseVersion(version)
	if err != nil {
		return false
	}
	for i := range m.Rules {
		r := &m.Rules[i]
		if r.Effect != EffectAllow {
			continue
		}
		from, _ := parseOrAll(r.From)
		to, _ := parseOrAll(r.To)
		if from.Contains(v) && slices.ContainsFunc(m.Releases, func(t Release) bool {
			tv, err := ParseVersion(t.Version)
			return err == nil && tv.Compare(v) < 0 && to.Contains(tv)
		}) {
			return true
		}
	}
	return false
}

func (u *Updater) capabilities() []string {
	out := slices.Clone(u.Capabilities)
	for kind := range u.Actions {
		out = append(out, "action:"+kind)
	}
	return out
}

// memoryRules turns what the state remembers into local rules, so that Resolve
// has one way to close an edge and no clock.
func (u *Updater) memoryRules(m *Manifest, d *StateData, q *Query) []Rule {
	var out []Rule
	caps := toSet(q.Capabilities, LibraryCapabilities())
	now := u.now()
	for i := range m.Releases {
		r := &m.Releases[i]
		a, _ := selectArtifact(r, q.Name, q.platform(), caps)
		if a == nil {
			continue
		}
		digest := a.Digest()
		held := slices.ContainsFunc(d.Failed, func(f FailedEdge) bool {
			if !sameVersion(f.From, q.Current) || f.Digest != digest {
				return false
			}
			return f.Rejected || (sameVersion(f.To, r.Version) && now.Before(f.At.Add(u.backoff(f.Failures))))
		})
		if held {
			out = append(out, Rule{
				ID: "failed:" + r.Version, Effect: EffectBlock, From: "=" + q.Current, To: "=" + r.Version, Reason: reasonFailed,
				Unlock: []string{GrantRetryFailed}, kind: ReasonFailed,
			})
		}
	}
	for _, x := range d.Downgraded {
		if offersDowngradeFrom(m, x) {
			out = append(out, Rule{ID: "downgraded:" + x, Effect: EffectBlock, To: "=" + x, Reason: "downgraded", kind: ReasonDowngrade})
		}
	}
	return out
}

// Check fetches and verifies the manifest and works out where to go. That an
// installation is up to date or held back is no error: it is in
// [Plan].Route, and Plan.Candidate is nil. An error means no trustworthy answer
// was found, or [ErrPendingRestart] when the release is installed already and
// awaits a restart.
func (u *Updater) Check(ctx context.Context) (*Plan, error) {
	minSerial := u.MinSerial
	if u.InsecureAcceptStale {
		minSerial = 0
	}
	st, err := u.state()
	if err != nil {
		return nil, err
	}
	resolver, err := NewResolver(ResolverConfig{
		State: st, MirrorClient: u.MirrorClient, Sources: u.Sources, Trust: u.Trust, Product: u.Product, Clock: u.Clock, MinSerial: minSerial,
		SourceGrace: u.SourceGrace, SequentialSources: u.SequentialSources,
	})
	if err != nil {
		return nil, err
	}
	resolver.insecureAcceptStale = u.InsecureAcceptStale
	if _, versionErr := ParseVersion(u.Current); versionErr != nil {
		return nil, fmt.Errorf("selfupdate: current version %q: %w", u.Current, versionErr)
	}
	plan := &Plan{}
	var state StateData
	caps := u.capabilities()
	opened, source, err := resolver.open(ctx, caps, func(opened *Opened) error {
		var stateErr error
		state, stateErr = u.fetchState(ctx, opened, plan)
		return stateErr
	})
	if err != nil {
		return nil, err
	}
	// A read-only check may explain the route, but cannot offer an update
	// until its replay protection is durable.
	saved := len(plan.Warnings) == 0
	m := opened.Manifest
	if u.OnManifest != nil {
		if err = u.OnManifest(ctx, opened); err != nil {
			return nil, err
		}
	}
	pending, err := u.settle(ctx, &state, plan)
	if err != nil {
		return nil, err
	}
	platform := u.platform()
	if platform.Kind == KindImage || platform.Kind.isPackage() {
		return nil, fmt.Errorf("%w: use Resolver for images and packages", ErrInvalid)
	}
	q := Query{
		Current: u.Current, Name: u.name(), OS: platform.OS, Arch: platform.Arch, Variant: platform.Variant, Kind: platform.Kind, Target: u.Target, InstallID: state.InstallID,
		Facts: u.Facts, Grants: u.Grants, Capabilities: caps,
	}
	q.LocalRules = append(slices.Clone(u.LocalRules), u.memoryRules(m, &state, &q)...)
	route, err := resolver.upgrade(opened, q, platform)
	if err != nil {
		return nil, err
	}
	plan.Route = route
	if pending {
		route.Status, route.Next, route.Artifact = RouteHandoffPending, nil, nil
		return plan, nil
	}
	if route.Next == nil || !saved {
		return plan, nil
	}
	maxSize := u.MaxArtifactSize
	if maxSize <= 0 {
		maxSize = 1 << 30
	}
	if route.Artifact.Size > maxSize {
		return nil, fmt.Errorf("%w: artifact of %d bytes", ErrTooLarge, route.Artifact.Size)
	}
	if a := state.Attempt; a != nil && a.Done && sameVersion(a.To, route.Next.Version) {
		return nil, fmt.Errorf("%w: %s", ErrPendingRestart, a.To)
	}
	if j, err := u.journal(); err == nil {
		if out, err := j.Peek(); err == nil && out.Status == StatusPending && sameVersion(out.Version, route.Next.Version) {
			return nil, fmt.Errorf("%w: %s", ErrPendingRestart, out.Version)
		}
	}
	c := &Candidate{
		Published:      m.Published,
		from:           u,
		resolution:     resolver.resolution(opened, source, route.Next, route.Artifact),
		Product:        m.Product,
		Version:        route.Next.Version,
		Channels:       route.Next.Channels,
		Labels:         route.Next.Labels,
		Current:        u.Current,
		MinPeerVersion: route.Next.MinPeerVersion,
		Notes:          route.Next.Notes,
		KeyIDs:         opened.KeyIDs,
		Attrs:          route.Next.Attrs,
		Artifact:       route.Artifact.clone(),
		artifact:       route.Artifact.clone(),
		Downgrade:      route.Downgrade,
		Reinstall:      route.Reinstall,
	}
	if u.Authorize != nil {
		if err := u.Authorize(ctx, c); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	plan.Candidate = c
	return plan, nil
}

// settle turns what earlier runs left unfinished into failures before routing,
// and reports a handed-off update still in its window. d is brought up to date.
// A state that cannot be written gives a warning, and the result holds for this
// check only.
func (u *Updater) settle(ctx context.Context, d *StateData, plan *Plan) (pending bool, err error) {
	timeout := u.HandoffTimeout
	if timeout <= 0 {
		timeout = time.Hour
	}
	now := u.now()
	expired := func(h *Handoff) bool { return h != nil && now.Sub(h.At) >= timeout }
	due := func(a *Handoff) bool {
		if a == nil {
			return false
		}
		settled, _ := u.settleAttempt(a, expired(a))
		return settled
	}
	st, err := u.state()
	if err != nil {
		return false, err
	}
	if st != nil && (expired(d.Handoff) || due(d.Attempt)) {
		apply := func(s *StateData) {
			if h := s.Handoff; expired(h) {
				s.Handoff = nil
				u.recordFailure(s, h.From, h.To, h.Digest, now)
			}
			if a := s.Attempt; a != nil {
				if settled, failed := u.settleAttempt(a, expired(a)); settled {
					s.Attempt = nil
					if failed {
						u.recordFailure(s, a.From, a.To, a.Digest, now)
					}
				}
			}
		}
		err = st.Update(ctx, func(s *StateData) error {
			apply(s)
			*d = *s
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				return false, err
			}
			plan.Warnings = append(plan.Warnings, fmt.Errorf("selfupdate: state not saved: %w", err))
			apply(d)
		}
	}
	return d.Handoff != nil && !expired(d.Handoff), nil
}

// settleAttempt says whether the record of an attempt has served its purpose,
// and whether it ends in a failure.
func (u *Updater) settleAttempt(a *Handoff, expired bool) (settled, failed bool) {
	if a.Done {
		// The installer finished. The record lasts until the new version runs;
		// a source version still running after the timeout means it did not
		// take effect.
		if !sameVersion(u.Current, a.From) {
			return true, false
		}
		return expired, expired
	}
	if !u.attemptLost() {
		return false, false
	}
	switch {
	case sameVersion(a.From, a.To):
		return true, false // A reinstallation has no other version to fall back to.
	case sameVersion(u.Current, a.To):
		// Confirmed, or undone and awaiting the restart: only the source
		// version can tell. The next attempt overwrites the record.
		return false, false
	case sameVersion(u.Current, a.From):
		return true, true
	}
	return true, false
}

// attemptLost reports an update whose fate no longer depends on anybody: no
// swap is under way or awaiting confirmation.
func (u *Updater) attemptLost() bool {
	j, err := u.journal()
	if err != nil {
		return false
	}
	out, err := j.Peek()
	return err == nil && (out.Status == StatusIdle || out.Status == StatusCleanup)
}

func (u *Updater) backoff(failures int) time.Duration {
	if u.FailureBackoff != nil {
		return u.FailureBackoff(failures)
	}
	config := backoff.Config{Initial: time.Hour, Max: 7 * 24 * time.Hour, Factor: 4}
	return config.Delay(failures, nil)
}

// recordFailure counts a failure that may be transient, with a wait that grows.
func (u *Updater) recordFailure(d *StateData, from, to, digest string, now time.Time) {
	n := 1
	for i := range d.Failed {
		f := &d.Failed[i]
		if !f.Rejected && f.From == from && f.To == to {
			if f.Digest == digest {
				n = f.Failures + 1
			}
			d.Failed = slices.Delete(d.Failed, i, i+1)
			break
		}
	}
	d.Failed = append(d.Failed, FailedEdge{From: from, To: to, Digest: digest, Failures: n, At: now})
}

func recordRejected(d *StateData, from, to, digest string) {
	if !slices.ContainsFunc(d.Failed, func(f FailedEdge) bool { return f.Rejected && f.From == from && f.Digest == digest }) {
		d.Failed = append(d.Failed, FailedEdge{From: from, To: to, Digest: digest, Rejected: true})
	}
}

// RecordOutcome remembers a failed update reported by [Journal.Startup], so
// that the next checks wait before trying that edge again and take another way
// meanwhile. Only a new version that never confirmed itself counts: an
// interrupted swap says nothing about it. Call it after every Startup; it does
// nothing otherwise. Should it never run, or after [Journal.Rollback], the next
// [Updater.Check] counts the undone update as a failure by itself.
func (u *Updater) RecordOutcome(ctx context.Context, out Outcome) error {
	if out.Status != StatusRolledBack {
		return nil
	}
	st, err := u.state()
	if err != nil || st == nil {
		return err
	}
	now := u.now()
	return st.Update(ctx, func(d *StateData) error {
		d.Attempt = nil
		if out.Cause == RollbackUnconfirmed && out.Digest != "" {
			u.recordFailure(d, out.Previous, out.Version, out.Digest, now)
		}
		return nil
	})
}

// RejectUpgrade is for a new version that finds on its first start that it
// cannot take over from out.Previous (see [CheckUpgradeFrom]): it remembers
// that and rolls the update back. Restart afterwards.
func (u *Updater) RejectUpgrade(ctx context.Context, out Outcome) error {
	st, err := u.state()
	if err != nil {
		return err
	}
	if st != nil {
		err = st.Update(ctx, func(d *StateData) error {
			d.Attempt = nil
			recordRejected(d, out.Previous, out.Version, out.Digest)
			return nil
		})
	}
	j, jerr := u.journal()
	if jerr != nil {
		return errors.Join(err, jerr)
	}
	return errors.Join(err, j.Rollback(ctx))
}

func sameVersion(a, b string) bool {
	c, err := CompareVersions(a, b)
	return err == nil && c == 0
}

// Update runs [Updater.Check] and [Updater.Apply] and returns the plan it
// followed; check Plan.Candidate for whether something was installed. A new
// version refusing the running one does not end it: Update goes on with the
// next way. It never downgrades: a downgrade stays in the plan for the caller
// to apply.
func (u *Updater) Update(ctx context.Context, op Operation) (*Plan, error) {
	tried := map[string]bool{}
	for {
		plan, err := u.Check(ctx)
		if err != nil {
			return nil, err
		}
		c := plan.Candidate
		if c == nil || c.Downgrade {
			return plan, nil
		}
		tried[c.Version] = true
		err = u.Apply(ctx, c, op)
		if errors.Is(err, ErrUpgradeFromRejected) {
			again, cerr := u.Check(ctx)
			if cerr == nil && again.Candidate != nil && !tried[again.Candidate.Version] {
				continue
			}
		}
		if err != nil {
			return plan, err
		}
		return plan, nil
	}
}

// Apply installs c as a pending update: the replaced files are kept as
// backups until [Journal.Commit] confirms the new version, and the next
// [Journal.Startup] rolls back an update that was never confirmed. Restart
// the program afterwards to run the new version. c must come from Check
// of this updater.
//
// Apply checks the journal before downloading anything: while another
// update is pending or in progress, or a finished one left files that
// cannot be deleted yet, it fails with [ErrBusy] at once. Otherwise it
// records the update under op (see [Journal.Operation]) before the
// download; a failure from then on is recorded with the step that failed:
// [ReasonDownload], [ReasonExtract], [ReasonVerify], [ReasonState] or
// [ReasonReplace]. An update run by an [ActionFunc], or with DryRun set,
// is not recorded. From the record on, [Journal.Recover] and
// [Journal.Startup] in another process return [ErrBusy] until Apply ends.
func (u *Updater) Apply(ctx context.Context, c *Candidate, op Operation) error {
	return u.install(ctx, c, op, true)
}

// Install installs c at once, with no confirmation step. It suits data
// files, such as rule databases, and programs that do not check their own
// health. The replaced files are deleted when the swap succeeds. It
// records op as [Updater.Apply] does.
func (u *Updater) Install(ctx context.Context, c *Candidate, op Operation) error {
	return u.install(ctx, c, op, false)
}

// Reasons [Updater] records for a failed operation (see [PhaseFailed]).
const (
	ReasonDownload = "download"
	ReasonExtract  = "extract"
	ReasonVerify   = "verify"
	// ReasonState means the updater state could not be written, or an
	// installer outside this process owns the installation.
	ReasonState = "state"
)

func executable(p string) (string, error) {
	if p == "" {
		var err error
		if p, err = os.Executable(); err != nil {
			return "", err
		}
	}
	p, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

func (u *Updater) files(c *Candidate) ([]File, error) {
	selected := u.Files
	if u.FilesFor != nil {
		var err error
		if selected, err = u.FilesFor(c); err != nil {
			return nil, err
		}
	}
	if !u.Journal.osPaths() {
		if len(selected) == 0 {
			return nil, errors.New("selfupdate: file targets required with a custom filesystem")
		}
		for _, file := range selected {
			if _, err := u.Journal.filePath(file.Target); err != nil {
				return nil, err
			}
		}
		return slices.Clone(selected), nil
	}
	exe, err := executable(u.Executable)
	if err != nil && (len(selected) == 0 || !allAbs(selected)) {
		return nil, err
	}
	if len(selected) == 0 {
		goos := u.platform().OS
		member := u.name()
		if goos == "windows" {
			member += ".exe"
		}
		return []File{{Member: member, Target: exe, Mode: 0o755}}, nil
	}
	out := make([]File, len(selected))
	for i, f := range selected {
		if !filepath.IsAbs(f.Target) {
			f.Target = filepath.Join(filepath.Dir(exe), f.Target)
		}
		out[i] = f
	}
	return out, nil
}

func allAbs(files []File) bool {
	for _, f := range files {
		if !filepath.IsAbs(f.Target) {
			return false
		}
	}
	return true
}

func (u *Updater) install(ctx context.Context, c *Candidate, op Operation, pending bool) (err error) {
	if c == nil || c.from != u {
		return ErrNotChecked
	}
	kind := actionReplace
	if a := c.artifact.Action; a != nil && a.Kind != "" {
		kind = a.Kind
	}
	st, err := u.state()
	if err != nil {
		return err
	}
	// Without a place to remember the outcome, a failure would repeat forever.
	if st != nil && !u.DryRun {
		if err = st.Update(ctx, func(*StateData) error { return nil }); err != nil {
			return fmt.Errorf("selfupdate: state cannot be written: %w", err)
		}
	}
	defer func() {
		if st != nil && errors.Is(err, ErrUpgradeFromRejected) {
			err = errors.Join(err, st.Update(context.WithoutCancel(ctx), func(d *StateData) error {
				recordRejected(d, c.Current, c.Version, c.artifact.Digest())
				return nil
			}))
		}
	}()
	var files []File
	if kind == actionReplace {
		if files, err = u.files(c); err != nil {
			return err
		}
	}
	j, err := u.journal()
	if err != nil {
		return err
	}
	out, err := j.Peek()
	if err == nil && out.Status == StatusCleanup {
		// Leftovers of a finished update; delete them now if possible.
		if _, err = j.Recover(ctx); err == nil {
			out, err = j.Peek()
		}
	}
	switch {
	case err != nil:
		return err
	case out.Status == StatusPending && sameVersion(out.Version, c.Version):
		return fmt.Errorf("%w: %s", ErrPendingRestart, out.Version)
	case out.Status != StatusIdle:
		return ErrBusy
	}
	for _, f := range files {
		if err = j.checkWritable(j.dir(f.Target)); err != nil {
			return err
		}
	}
	a := c.artifact
	if kind == actionReplace && !a.Format.archive() && (len(files) != 1 || files[0].Dir) {
		return fmt.Errorf("selfupdate: a %v artifact installs exactly one file", a.Format)
	}
	opts := ReplaceOptions{Operation: op, Version: c.Version, Previous: c.Current, Digest: a.Digest(), Pending: pending}
	if u.DryRun {
		opts.Operation = Operation{} // nothing is installed: keep the last record
	}
	var staged *Staged
	reason := ReasonDownload
	if kind == actionReplace {
		targets := make([]string, len(files))
		for i, f := range files {
			targets[i] = f.Target
		}
		// Recorded before the download, so that the operation is known
		// from now on, also to a later process.
		if staged, err = j.Stage(ctx, opts, targets...); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, staged.Abort(context.WithoutCancel(ctx), reason)) }()
	}
	dir := u.DownloadDir
	if dir == "" {
		if dir, err = os.MkdirTemp("", "selfupdate-"); err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(dir) }()
	}
	download := filepath.Join(dir, "selfupdate-"+downloadKey(a)+".download")
	f, err := u.downloadShared(ctx, c, download)
	if err != nil {
		return err
	}
	defer func() {
		closeQuietly(f)
		_ = os.Remove(download)
	}()
	if kind != actionReplace {
		return u.runAction(ctx, c, kind, st, f)
	}
	reason = ReasonExtract
	// A member installed at several targets is extracted once and copied.
	var members []Member
	first := map[string]string{} // member name -> staged path
	type stagedCopy struct {
		from, to string
		mode     fs.FileMode
	}
	var copies []stagedCopy
	for i, p := range staged.Paths() {
		fl := files[i]
		if fl.Dir {
			continue
		}
		if from, ok := first[fl.Member]; ok {
			copies = append(copies, stagedCopy{from, p, fl.Mode})
			continue
		}
		first[fl.Member] = p
		members = append(members, Member{Name: fl.Member, Path: p, Mode: fl.Mode})
	}
	if len(members) > 0 {
		if err := extract(ctx, f, a.Size, a.Format, members, u.Extract, j); err != nil {
			return err
		}
	}
	for _, c := range copies {
		if err := j.copyStaged(c.from, c.to, c.mode); err != nil {
			return err
		}
	}
	for i, p := range staged.Paths() {
		if fl := files[i]; fl.Dir {
			if err := extractDir(ctx, f, a.Size, a.Format, fl.Member, p, u.Extract, j); err != nil {
				return err
			}
		}
	}
	reason = ReasonVerify
	if u.Verify != nil {
		if err := u.Verify(ctx, c, staged.Paths(), f); err != nil {
			return err
		}
	}
	if u.DryRun {
		return nil
	}
	reason = ReasonState
	if st != nil {
		at := &Handoff{At: u.now(), From: c.Current, To: c.Version, Digest: opts.Digest}
		if err := st.Update(ctx, func(d *StateData) error {
			if d.Handoff != nil || (d.Attempt != nil && d.Attempt.Done) {
				return ErrBusy // An installer owns the installation.
			}
			if pending {
				// Written first: a rollback may leave no other trace in the state.
				d.Attempt = at
			}
			return nil
		}); err != nil {
			return err
		}
	}
	reason = ReasonReplace
	if err := staged.Replace(ctx); err != nil {
		if st != nil {
			err = errors.Join(err, st.Update(context.WithoutCancel(ctx), func(d *StateData) error {
				d.Attempt = nil
				return nil
			}))
		}
		return err
	}
	return u.recordDowngrade(ctx, c, st)
}

// downloadShared is download for updaters that may share DownloadDir: they take
// turns while the file is written. A finished file is only read, so the lock
// ends with the download, and whoever comes next verifies and reuses the file.
func (u *Updater) downloadShared(ctx context.Context, c *Candidate, dst string) (*os.File, error) {
	if u.DownloadDir != "" {
		j := u.Journal
		if !j.osPaths() {
			j.FS = nil // Downloads are OS files, outside the installation filesystem.
		}
		j.Clock = u.Clock
		l, err := j.lock(ctx, dst+".lock")
		if err != nil {
			return nil, err
		}
		defer closeQuietly(l)
	}
	return c.resolution.Download(ctx, dst, DownloadOptions{Progress: u.Progress})
}

// recordDowngrade keeps a downgrade from being undone by the next check while
// the manifest still offers it.
func (u *Updater) recordDowngrade(ctx context.Context, c *Candidate, st State) error {
	if !c.Downgrade || st == nil {
		return nil
	}
	return st.Update(context.WithoutCancel(ctx), func(d *StateData) error {
		if !slices.Contains(d.Downgraded, c.Current) {
			d.Downgraded = append(d.Downgraded, c.Current)
		}
		return nil
	})
}

func (u *Updater) runAction(ctx context.Context, c *Candidate, kind string, st State, f *os.File) error {
	action, ok := u.Actions[kind]
	if !ok {
		return fmt.Errorf("selfupdate: no action %q", kind)
	}
	if u.Verify != nil {
		if err := u.Verify(ctx, c, nil, f); err != nil {
			return err
		}
	}
	if u.DryRun {
		return nil
	}
	// One installer at a time, also against a swap of the journal's own. The
	// action runs under this file lock: it may use the state and the journal,
	// but must not stage files or apply another candidate of this journal.
	j, err := u.journal()
	if err != nil {
		return err
	}
	l, err := j.tryLock(ctx, j.stageLock())
	if errors.Is(err, fs.ErrExist) {
		return ErrBusy
	}
	if err != nil {
		return err
	}
	defer closeQuietly(l)
	// The journal was checked before the download: a swap may have come since.
	out, err := j.Peek()
	if err != nil {
		return err
	}
	if out.Status != StatusIdle {
		return ErrBusy
	}
	ac := ActionContext{Candidate: c, Artifact: f, Params: c.artifact.Action.Params}
	if st != nil {
		// Recorded before the installer starts: it may end this process, and a
		// restart must not start a second one.
		h := &Handoff{At: u.now(), From: c.Current, To: c.Version, Digest: c.artifact.Digest()}
		var snapshot StateData
		if err = st.Update(ctx, func(d *StateData) error {
			if d.Handoff != nil {
				return ErrBusy
			}
			if a := d.Attempt; a != nil && a.Done {
				// A candidate from before that installer finished.
				if sameVersion(a.To, c.Version) && a.Digest == h.Digest {
					return fmt.Errorf("%w: %s", ErrPendingRestart, a.To)
				}
				return ErrBusy
			}
			snapshot = *d
			d.Handoff = h
			return nil
		}); err != nil {
			return err
		}
		if ac.StateSnapshot, err = json.Marshal(&snapshot); err != nil {
			return errors.Join(err, clearHandoff(ctx, st))
		}
	}
	res, err := action(ctx, ac)
	if err != nil {
		if st != nil {
			err = errors.Join(err, clearHandoff(ctx, st))
		}
		return err
	}
	if res != ActionHandedOff && st != nil {
		now := u.now()
		if err := st.Update(context.WithoutCancel(ctx), func(d *StateData) error {
			d.Handoff = nil
			// Remembered until the new version runs, so that no other process
			// starts the installer again. A reinstallation changes no version.
			if !sameVersion(c.Current, c.Version) {
				d.Attempt = &Handoff{At: now, From: c.Current, To: c.Version, Digest: c.artifact.Digest(), Done: true}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return u.recordDowngrade(ctx, c, st)
}

func clearHandoff(ctx context.Context, st State) error {
	return st.Update(context.WithoutCancel(ctx), func(d *StateData) error {
		d.Handoff = nil
		return nil
	})
}

// copyStaged copies the staged file from to the staging path to, with the
// target's configured permission bits. Like extraction it never replaces an existing file.
func (j Journal) copyStaged(from, to string, mode fs.FileMode) error {
	in, err := j.filesystem().Open(from)
	if err != nil {
		return err
	}
	defer closeQuietly(in)
	fi, err := j.filesystem().Stat(from)
	if err != nil {
		return err
	}
	return j.writeLimited(to, mode, in, fi.Size())
}

// downloadKey names the download file after the content, so a resumed
// download never mixes two artifacts.
func downloadKey(a Artifact) string {
	if a.SHA512 != "" {
		return a.SHA512[:32]
	}
	return a.SHA256[:32]
}
