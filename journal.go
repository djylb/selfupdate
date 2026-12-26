package selfupdate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/djylb/lifecycle/backoff"
	"github.com/djylb/lifecycle/rt"
	"github.com/djylb/timeshim"
)

// Errors returned by [Journal] operations.
var (
	ErrBusy           = errors.New("selfupdate: another update is in progress or awaits confirmation")
	ErrNotPending     = errors.New("selfupdate: no update awaits confirmation")
	ErrCorruptJournal = errors.New("selfupdate: corrupt journal")
	ErrStageEnded     = errors.New("selfupdate: staged update has ended")
	// ErrUnknownOperation means the journal holds no record of the
	// operation: it was never recorded, or a later one replaced its record.
	ErrUnknownOperation = errors.New("selfupdate: unknown operation")
)

// Status is what [Journal.Recover], [Journal.Startup] and [Journal.Peek]
// found.
type Status int

// The journal states.
const (
	// StatusIdle means no update was in flight; run normally.
	StatusIdle Status = iota
	// StatusPending means a new version is installed but not confirmed.
	// Check its health, then call [Journal.Commit].
	StatusPending
	// StatusRolledBack means a failed or unconfirmed update was undone and
	// the previous files are back in place. This process still runs the
	// code that was rolled back, so restart it (see [Relaunch]).
	StatusRolledBack
	// StatusInProgress means an update is being staged or swapped right
	// now, or was interrupted and awaits recovery. Only [Journal.Peek]
	// reports it.
	StatusInProgress
	// StatusCleanup means an update finished but left files that could
	// not be deleted yet, such as a replaced executable that still runs on
	// Windows. No new update can start until a [Journal.Recover] (or the
	// start of the next update) deletes them. Only [Journal.Peek] reports
	// it.
	StatusCleanup
)

// String returns "idle", "pending", "rolled back", "in progress" or
// "cleaning up".
func (s Status) String() string {
	switch s {
	case StatusIdle:
		return "idle"
	case StatusPending:
		return "pending"
	case StatusRolledBack:
		return "rolled back"
	case StatusInProgress:
		return "in progress"
	case StatusCleanup:
		return "cleaning up"
	}
	return fmt.Sprintf("Status(%d)", int(s))
}

// Operation names an update so that its progress and result can be
// queried with [Journal.Operation], also after the update finished and the
// program restarted. The journal keeps the record of the current update
// and of the last finished one.
type Operation struct {
	// Meta is opaque data of the caller, kept with the record.
	Meta map[string]string `json:"meta,omitempty"`
	// ID names the update. Empty means the update is not recorded for
	// [Journal.Operation]. Use a new ID for every request: a request
	// refused before it was recorded leaves the record of an earlier
	// update with the same ID.
	ID string `json:"id"`
}

// Outcome describes the update recorded in a journal.
type Outcome struct {
	// Operation is the operation of the update, as passed in
	// [ReplaceOptions].
	Operation Operation
	// Version is the version that was installed by the update, as passed
	// in [ReplaceOptions]. After a rollback it names the version that
	// failed; see [Updater.RecordOutcome].
	Version string
	// Previous is the version that was replaced.
	Previous string
	// Digest identifies the installed artifact, as passed in
	// [ReplaceOptions].
	Digest string
	// Boots counts the starts of a pending update so far.
	Boots int
	// Status says what happened.
	Status Status
	// Cause says why an update was rolled back.
	Cause RollbackCause
}

// RollbackCause says why [StatusRolledBack] happened.
type RollbackCause int

const (
	// RollbackNone means no rollback happened.
	RollbackNone RollbackCause = iota
	// RollbackUnconfirmed means a new version used up its starts without
	// [Journal.Commit]: its health check failed or it did not get that far.
	RollbackUnconfirmed
	// RollbackInterrupted means the swap itself was cut short, as by a power
	// failure, which says nothing about the new version.
	RollbackInterrupted
	// RollbackRequested means [Journal.Rollback] undid the update.
	RollbackRequested
)

// Replacement pairs a staged file or directory with the one it replaces.
type Replacement struct {
	// Staged is the new file or directory. It must be in the same
	// directory as Target, so the swap is a rename; see [StagingPath].
	Staged string
	// Target is what to replace. It need not exist yet; if it does, it
	// must be of the same kind (regular file or directory) as Staged.
	// Resolve symlinks first if the link itself must be kept.
	Target string
}

// ReplaceOptions describes an update for the journal.
type ReplaceOptions struct {
	// Operation names the update for [Journal.Operation].
	Operation Operation
	// Version, Previous and Digest are recorded for [Outcome] and
	// [OperationStatus].
	Version, Previous, Digest string
	// Pending keeps the backups and leaves the update awaiting
	// [Journal.Commit]; otherwise the replacement is final at once.
	Pending bool
}

// Journal records an update in a small file so that it can be committed or
// rolled back, also by a later process after a crash or power loss. All
// files replaced in one update share one journal.
//
// Every move is made recoverable before it happens: the journal names each
// target's staged, backup and trash path up front and is written
// atomically, and recovery decides each target's state from which of those
// paths exist, so it can be repeated after any interruption. While a
// journal exists no other update can start.
//
// Operations on one journal are serialized by a file lock. Lock files exist
// only while held; Startup removes those a crashed process left behind. A method's context bounds the wait for
// the lock; a swap that has started is never abandoned halfway.
//
// If the new version cannot even reach Startup, nothing rolls it back by
// itself: let a supervisor or a pre-start hook call Startup, or Rollback, on
// JournalFor the program. A journal damaged from outside is
// ErrCorruptJournal: restore the files from their *.selfupdate-old backups
// by hand and delete it. The backup is a hard link where the filesystem has
// them, else a copy, which needs the space.
//
// On Windows a running executable can be renamed but not overwritten; its
// old file is deleted at a later start. Other open files cannot be renamed,
// so close data files, and all files of a directory, before replacing them.
// New files take the access list of the directory there.
type Journal struct {
	// Clock supplies retry deadlines and timers. Nil uses the system clock.
	Clock timeshim.Clock
	// FS supplies journal and installation file operations. Nil uses native
	// OS paths. When set, paths are slash-separated names in FS. A filesystem
	// supporting symbolic links must also provide Lstat(name string)
	// (fs.FileInfo, error), so staged directory trees can be synced without
	// following links. Without Lstat, Stat must describe entries themselves.
	// Directory enumeration uses ReadDir(name string) ([]fs.DirEntry, error)
	// when available, then a directory handle's ReadDir method, then Glob.
	// A Glob fallback must return all matching entries or an error; the
	// standard fs.Glob, which suppresses I/O errors, is not sufficient for
	// a custom filesystem backed by fallible storage.
	//
	// A method Link(from, to string) error saves the old files as hard links
	// instead of copies. Replacing a file needs an atomic Replace and staged
	// files with Sync, replacing a directory MkdirAll and a readable staged
	// tree, and an entry with other permissions Chmod. Where the system has
	// no file locks, FS has to supply an exclusive one.
	FS rt.FS
	// Path is the journal file.
	Path string
	// RenameRetry is how long a rename is retried while another process
	// holds the file open, which blocks renames on Windows (virus
	// scanners do this to new executables). Zero means 10 seconds.
	RenameRetry time.Duration
}

// JournalFor returns the journal kept next to the file target.
func JournalFor(target string) Journal {
	return Journal{Path: target + ".selfupdate.json"}
}

// ExecutableJournal returns the journal next to the running executable,
// with symlinks resolved. It is the journal of an [Updater] whose Journal
// is not set.
func ExecutableJournal() (Journal, error) {
	exe, err := executable("")
	if err != nil {
		return Journal{}, err
	}
	return JournalFor(exe), nil
}

// StagingPath returns a fresh path next to target for a staged copy.
func StagingPath(target string) string {
	return target + ".selfupdate-new-" + rand.Text()[:12]
}

const (
	phaseStaging   = "staging"
	phaseApplying  = "applying"
	phasePending   = "pending"
	phaseRestoring = "restoring"
	phaseCleanup   = "cleanup"
	phaseDone      = "done" // the record of the last finished operation
	backupSuffix   = ".selfupdate-old"
)

type journalFile struct {
	Target  string `json:"target"`
	Staged  string `json:"staged"`
	Backup  string `json:"backup"`
	Trash   string `json:"trash"`
	Existed bool   `json:"existed"`
}

type journalState struct {
	Op       *Operation    `json:"op,omitempty"`
	Phase    string        `json:"phase"`
	Result   string        `json:"result,omitempty"` // set once the update ends
	Reason   string        `json:"reason,omitempty"` // why it failed
	Version  string        `json:"version,omitempty"`
	Previous string        `json:"previous,omitempty"`
	Digest   string        `json:"digest,omitempty"`
	Cause    RollbackCause `json:"cause,omitempty"`
	Files    []journalFile `json:"files"`
	Boots    int           `json:"boots"`
}

// testHookStep, when set by a test, is called at journal and filesystem boundaries.
// testHookRename, when set, is called before every rename of a file and
// may fail it.
var (
	testHookStep   func(step string)
	testHookRename func(from, to string) error
)

func step(name string) {
	if testHookStep != nil {
		testHookStep(name)
	}
}

// opLock serializes operations on the journal; stageLock is held by a
// [Staged] for its whole life, so that recovery can tell a live stager
// from a dead one.
func (j Journal) opLock() string    { return j.Path + ".lock" }
func (j Journal) stageLock() string { return j.Path + ".stage.lock" }

func (j Journal) withLock(ctx context.Context, fn func() error) error {
	l, err := j.lock(ctx, j.opLock())
	if err != nil {
		return err
	}
	defer closeQuietly(l)
	step("locked")
	return fn()
}

// exists reports whether the journal file exists. Errors other than
// absence count as existence, so the caller goes on to report them.
func (j Journal) exists() bool {
	_, err := j.lstat(j.Path)
	return !errors.Is(err, fs.ErrNotExist)
}

// load reads the journal; ok is false when there is none.
func (j Journal) load() (st journalState, ok bool, err error) {
	data, err := j.readFile(j.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, false, nil
	}
	if err != nil {
		return st, false, err
	}
	if err := json.Unmarshal(data, &st); err != nil || st.Phase == "" {
		// The journal is only ever replaced by rename, so this is damage
		// from outside; refuse to guess.
		return st, false, fmt.Errorf("%w: %s", ErrCorruptJournal, j.Path)
	}
	return st, true, nil
}

// save replaces the journal atomically and durably.
func (j Journal) save(st *journalState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := j.publish(j.Path, data); err != nil {
		return err
	}
	step("saved " + st.Phase)
	return nil
}

func (j Journal) remove() error {
	fsys := j.filesystem()
	if err := fsys.Remove(j.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := fsys.SyncDir(j.dir(j.Path)); err != nil {
		return err
	}
	step("removed journal")
	return nil
}

func (j Journal) readFile(name string) ([]byte, error) {
	return j.filesystem().ReadFile(name)
}

type journalFS struct {
	rt.FS
	dir string
	j   Journal
}

func (f journalFS) Replace(from, to string) error {
	return f.j.retryRename(func() (error, bool) { return f.replaceOnce(from, to), true })
}

func (f journalFS) replaceOnce(from, to string) error {
	if testHookRename != nil {
		oldPath, newPath := from, to
		if f.dir != "" {
			oldPath, newPath = f.j.join(f.dir, from), f.j.join(f.dir, to)
		}
		if err := testHookRename(oldPath, newPath); err != nil {
			return err
		}
	}
	return f.FS.Replace(from, to)
}

// A single rename may always be retried on a transient error. A pair
// may only be retried when the original names are back in place.
func (j Journal) retryRename(rename func() (err error, canRetry bool)) error {
	budget := j.RenameRetry
	if budget <= 0 {
		budget = 10 * time.Second
	}
	clock := timeshim.Or(j.Clock)
	deadline := clock.Now().Add(budget)
	retry := backoff.New(backoff.Config{Initial: 10 * time.Millisecond, Max: 500 * time.Millisecond, Factor: 2}, nil)
	for {
		err, canRetry := rename()
		if !canRetry || !transientRename(err) {
			return err
		}
		left := deadline.Sub(clock.Now())
		if left <= 0 {
			return err
		}
		if d := retry.Next(); d < left {
			<-timeshim.NewTimer(clock, d).C
		} else {
			<-timeshim.NewTimerAt(clock, deadline).C
		}
		if !clock.Now().Before(deadline) {
			return err
		}
	}
}

// transientRename reports whether a rename failed only for a moment and
// is worth retrying; see the platform's transientRenameErrors.
func transientRename(err error) bool {
	for _, t := range transientRenameErrors {
		if errors.Is(err, t) {
			return true
		}
	}
	return false
}

// move renames the file at from to the path to and makes the rename durable.
func (j Journal) move(from, to string) error {
	f := journalFS{FS: j.filesystem(), j: j}
	if err := f.Replace(from, to); err != nil {
		return err
	}
	step("renamed " + j.base(from))
	if err := f.SyncDir(j.dir(to)); err != nil {
		return err
	}
	step("moved " + j.base(from))
	return nil
}

// Replace swaps every staged file or directory into place, keeping the
// replaced ones as backups. If installation or recording its final state
// fails, restoration is attempted before returning the error. With
// [ReplaceOptions.Pending] the update then awaits [Journal.Commit];
// otherwise the backups are removed at once. After commitment is recorded,
// a cleanup error leaves the installed files in place; [Journal.Recover]
// retries the cleanup.
//
// On Unix each existing regular file stays at its path until a single
// rename replaces it. Rollback does the same. Directory swaps and native
// Windows swaps can leave the path absent between two renames. In that
// case another program can run [Journal.Startup] to restore it.
// An untracked backup causes an error matching [fs.ErrExist].
//
// The staged files are recorded only from this call on; to have staged
// files cleaned up after a crash before the swap, use [Journal.Stage].
// The new files take the permission bits (setuid, setgid and sticky bits
// are dropped) and, where the process may set them, the owner and group
// of the files they replace; for a directory this applies to the
// directory itself. Regular files and directory entries in a staged tree
// are synced before replacement. The staged tree must be readable; symbolic
// links and other special entries are preserved without opening them.
func (j Journal) Replace(ctx context.Context, set []Replacement, opts ReplaceOptions) error {
	if len(set) == 0 {
		return errors.New("selfupdate: nothing to replace")
	}
	return j.withLock(ctx, func() error {
		if err := j.idle(); err != nil {
			return err
		}
		// Actions reserve the installation with the stage lock while the
		// journal stays idle. Direct replacements must honor that owner too.
		sl, err := j.tryLock(ctx, j.stageLock())
		if errors.Is(err, fs.ErrExist) {
			return ErrBusy
		}
		if err != nil {
			return err
		}
		defer closeQuietly(sl)
		files := make([]journalFile, 0, len(set))
		for _, r := range set {
			f, err := j.newJournalFile(r.Target, r.Staged)
			if err != nil {
				return err
			}
			files = append(files, f)
		}
		return j.apply(&journalState{Files: files}, opts)
	})
}

// Staged is an update recorded before its new files are written, so that a
// crash while preparing them leaves nothing behind: the next
// [Journal.Recover] deletes them. Its operation is recorded as accepted
// from Stage on. A Staged holds a lock until
// [Staged.Replace] succeeds or [Staged.Abort] is called, and recovery
// treats the update as in progress meanwhile, so always end it; deferring
// Abort is the simplest way. Its methods may be called from any
// goroutine.
type Staged struct {
	lock     io.Closer // nil once ended
	j        Journal
	files    []journalFile
	opts     ReplaceOptions
	mu       sync.Mutex
	replaced bool
}

// Stage records an update of targets (files or directories), described by
// opts, and returns the paths to write the new ones to, in the order of
// targets. The paths do not exist yet. Call [Staged.Replace] when they are
// written, or [Staged.Abort].
func (j Journal) Stage(ctx context.Context, opts ReplaceOptions, targets ...string) (*Staged, error) {
	if len(targets) == 0 {
		return nil, errors.New("selfupdate: nothing to stage")
	}
	var s *Staged
	err := j.withLock(ctx, func() error {
		if err := j.idle(); err != nil {
			return err
		}
		files := make([]journalFile, 0, len(targets))
		for _, t := range targets {
			f, err := j.planFile(t, "")
			if err != nil {
				return err
			}
			if slices.ContainsFunc(files, func(o journalFile) bool { return o.Target == f.Target }) {
				return fmt.Errorf("selfupdate: %s replaced twice", f.Target)
			}
			files = append(files, f)
		}
		// Stage locks are taken under the journal lock, or held by
		// a running action for its whole run; held means somebody is at work.
		sl, err := j.tryLock(ctx, j.stageLock())
		if errors.Is(err, fs.ErrExist) {
			return ErrBusy
		}
		if err != nil {
			return err
		}
		st := journalState{Phase: phaseStaging, Files: files}
		st.describe(opts)
		if err := j.save(&st); err != nil {
			closeQuietly(sl)
			return err
		}
		// describe cloned the caller's metadata. Keep that same snapshot
		// for later phases instead of retaining the input map.
		opts.Operation = st.operation()
		s = &Staged{lock: sl, j: j, files: files, opts: opts}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Paths returns the staging paths, in the order of the targets.
func (s *Staged) Paths() []string {
	out := make([]string, len(s.files))
	for i, f := range s.files {
		out[i] = f.Staged
	}
	return out
}

// Replace swaps the staged files into place like [Journal.Replace], with
// the options given to [Journal.Stage]. If it fails before anything was
// swapped, the update stays staged and Abort deletes it; once swapping
// started, an installation failure attempts to restore the old files and
// records the update as failed. An error cleaning up an already committed
// update leaves its installed files in place; [Journal.Recover] retries
// the cleanup.
func (s *Staged) Replace(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return ErrStageEnded
	}
	return s.j.withLock(ctx, func() error {
		if err := s.owned(); err != nil {
			s.end()
			return err
		}
		files := make([]journalFile, len(s.files))
		for i, f := range s.files {
			nf, err := s.j.newJournalFile(f.Target, f.Staged)
			if err != nil {
				return err
			}
			nf.Trash = f.Trash
			files[i] = nf
		}
		err := s.j.apply(&journalState{Files: files}, s.opts)
		if err == nil {
			s.replaced = true
			s.end()
			return nil
		}
		if s.owned() != nil {
			s.end() // the swap started and was undone, or awaits recovery
		}
		return err
	})
}

// Abort deletes the staged files and ends the update, recorded as failed
// for reason, such as the step that failed. After a successful
// [Staged.Replace] it does nothing, so it can be deferred right after
// [Journal.Stage].
//
// ctx bounds the wait for another operation on the journal. If it ends
// first, the update still ends but stays recorded, and the next
// [Journal.Recover] or [Journal.Startup] deletes the staged files and
// records the failure with reason [ReasonInterrupted].
func (s *Staged) Abort(ctx context.Context, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	defer s.end() // also when the wait fails: recovery then sees a dead stager
	return s.j.withLock(ctx, func() error {
		defer s.end()
		if s.owned() != nil {
			// The journal was removed from outside: delete what is ours.
			return s.j.removeStaged(s.files)
		}
		st := journalState{Files: s.files}
		st.describe(s.opts)
		return s.j.dropStaging(&st, reason)
	})
}

// end releases the stage lock, normally under the journal lock.
func (s *Staged) end() {
	if s.lock != nil {
		closeQuietly(s.lock)
		s.lock = nil
	}
}

// owned checks that the journal still records this staging.
func (s *Staged) owned() error {
	st, ok, err := s.j.load()
	if err != nil {
		return err
	}
	same := func(a, b journalFile) bool { return a.Target == b.Target && a.Staged == b.Staged }
	if !ok || st.Phase != phaseStaging || !slices.EqualFunc(st.Files, s.files, same) {
		return ErrStageEnded
	}
	return nil
}

func (j Journal) removeStaged(files []journalFile) error {
	for _, f := range files {
		if err := j.removeAll(f.Staged); err != nil {
			return err
		}
		if err := j.filesystem().SyncDir(j.dir(f.Staged)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// dropStaging deletes the staged files of st and ends it as failed.
func (j Journal) dropStaging(st *journalState, reason string) error {
	if err := j.removeStaged(st.Files); err != nil {
		return err
	}
	st.Result, st.Reason = resultFailed, reason
	if err := j.keepRecord(st); err != nil {
		return err
	}
	return j.remove()
}

// idle returns nil when no update is in flight, finishing a cleanup left
// by an earlier one if needed. The caller holds the lock.
func (j Journal) idle() error {
	st, ok, err := j.load()
	if err != nil || !ok {
		return err
	}
	if st.Phase != phaseCleanup {
		return ErrBusy
	}
	if err := j.cleanup(&st); err != nil {
		return err
	}
	if _, ok, err := j.load(); err != nil || ok {
		return errors.Join(err, ErrBusy)
	}
	return nil
}

// planFile fills in the paths of a target in an update.
func (j Journal) planFile(target, staged string) (journalFile, error) {
	target, err := j.filePath(target)
	if err != nil {
		return journalFile{}, err
	}
	if staged == "" {
		staged = StagingPath(target)
	}
	if staged, err = j.filePath(staged); err != nil {
		return journalFile{}, err
	}
	if j.dir(staged) != j.dir(target) {
		return journalFile{}, fmt.Errorf("selfupdate: %s is not staged next to %s", staged, target)
	}
	if target == "." || staged == "." || staged == target {
		return journalFile{}, fs.ErrInvalid
	}
	return journalFile{
		Target: target,
		Staged: staged,
		Backup: target + backupSuffix,
		Trash:  target + ".selfupdate-trash-" + rand.Text()[:12],
	}, nil
}

// newJournalFile plans a replacement and checks its files. It changes
// nothing but the staged file's permissions and owner.
func (j Journal) newJournalFile(target, staged string) (journalFile, error) {
	f, err := j.planFile(target, staged)
	if err != nil {
		return journalFile{}, err
	}
	return f, j.prepare(&f)
}

func (j Journal) prepare(f *journalFile) error {
	sfi, err := j.lstat(f.Staged)
	if err != nil {
		return err
	}
	if !sfi.Mode().IsRegular() && !sfi.IsDir() {
		return fmt.Errorf("selfupdate: staged %s is neither a regular file nor a directory", f.Staged)
	}
	fi, err := j.lstat(f.Target)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f.Existed = err == nil
	if f.Existed && (fi.Mode().Type() != sfi.Mode().Type() || os.SameFile(fi, sfi)) {
		return fmt.Errorf("selfupdate: %s and %s must be distinct entries of the same kind", f.Target, f.Staged)
	}
	// Open before changing ownership or permissions, which may take away
	// our access. Sync after the changes, including for caller-staged files.
	var file rt.ReadFileHandle
	if sfi.Mode().IsRegular() {
		file, err = j.openForSync(f.Staged)
		if err != nil {
			return err
		}
		defer closeQuietly(file)
	} else if err := j.syncDirTree(f.Staged); err != nil {
		return err
	}
	if f.Existed {
		if err := j.matchMetadata(f.Staged, sfi, fi); err != nil {
			return err
		}
	}
	if file != nil {
		if err := file.Sync(); err != nil {
			return err
		}
		step("synced " + j.base(f.Staged))
	} else {
		// Persist the root's metadata changes as well as its children.
		if err := j.filesystem().SyncDir(f.Staged); err != nil {
			return err
		}
		step("synced directory metadata " + j.base(f.Staged))
	}
	return nil
}

func (j Journal) matchMetadata(name string, current, source fs.FileInfo) error {
	fsys := j.filesystem()
	if metadata, ok := fsys.(interface {
		Chmod(name string, mode fs.FileMode) error
	}); ok {
		if err := metadata.Chmod(name, source.Mode().Perm()); err != nil {
			return err
		}
	} else if current.Mode().Perm() != source.Mode().Perm() {
		return &fs.PathError{Op: "chmod", Path: name, Err: errors.ErrUnsupported}
	}
	if owner, ok := fsys.(interface {
		CopyOwner(name string, info fs.FileInfo) error
	}); ok {
		return owner.CopyOwner(name, source)
	}
	return nil
}

// apply records st as applying and swaps its files. The caller holds the
// lock and has checked that no update is in flight.
func (j Journal) apply(st *journalState, opts ReplaceOptions) error {
	paths := make(map[string]bool)
	for _, f := range st.Files {
		for _, p := range []string{f.Target, f.Staged, f.Backup, f.Trash} {
			if paths[p] {
				return fmt.Errorf("selfupdate: %s used twice", p)
			}
			paths[p] = true
		}
		// idle has finished any recorded cleanup. An untracked backup
		// may be the only remaining copy of an earlier installation.
		if err := j.requireAbsent(f.Backup); err != nil {
			return err
		}
		// Recovery relies on the staged name even for files the swap
		// hasn't reached yet. The journal may live in a different directory.
		if err := j.filesystem().SyncDir(j.dir(f.Staged)); err != nil {
			return err
		}
		step("prepared " + j.base(f.Staged))
	}
	st.Phase = phaseApplying
	st.describe(opts)
	if err := j.save(st); err != nil {
		return err
	}
	for _, f := range st.Files {
		if err := j.swap(f); err != nil {
			st.Result, st.Reason = resultFailed, ReasonReplace
			return errors.Join(err, j.restore(st))
		}
	}
	if opts.Pending {
		st.Phase = phasePending
		if err := j.save(st); err != nil {
			st.Result, st.Reason = resultFailed, ReasonReplace
			return errors.Join(err, j.restore(st))
		}
		return nil
	}
	// Recording an immediate commit is still part of installation. No
	// backup has been deleted yet, so a publication error can be rolled back.
	if err := j.beginCleanup(st); err != nil {
		st.Result, st.Reason = resultFailed, ReasonReplace
		return errors.Join(err, j.restore(st))
	}
	return j.cleanup(st)
}

func (j Journal) swap(f journalFile) error {
	if !f.Existed {
		return j.move(f.Staged, f.Target)
	}
	return j.replaceExisting(f.Target, f.Backup, f.Staged)
}

func (j Journal) fileExists(p string) (bool, error) {
	_, err := j.lstat(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func (j Journal) requireAbsent(name string) error {
	present, err := j.fileExists(name)
	if present {
		return &fs.PathError{Op: "reserve", Path: name, Err: fs.ErrExist}
	}
	return err
}

// restore undoes the swaps recorded in st, in reverse order, and ends the
// journal. It may be repeated any number of times after an interruption.
func (j Journal) restore(st *journalState) error {
	if st.Phase != phaseRestoring {
		// Trash can first appear during restore. A staged name can
		// survive an interrupted swap, but never a completed one.
		for _, f := range st.Files {
			if err := j.requireAbsent(f.Trash); err != nil {
				return err
			}
			if st.Phase == phasePending {
				if err := j.requireAbsent(f.Staged); err != nil {
					return err
				}
			}
		}
		st.Phase = phaseRestoring
		if st.Result == "" {
			st.Result = resultRolledBack
		}
		if err := j.save(st); err != nil {
			return err
		}
	}
	for _, v := range slices.Backward(st.Files) {
		if err := j.restoreFile(v); err != nil {
			return err // the journal stays in restoring; retry later
		}
	}
	return j.cleanup(st)
}

// restoreFile brings one target back to its state before the update.
// The staged name survives until installation, the trash name until
// cleanup after rollback. Neither is ever used as a source of old bytes.
func (j Journal) restoreFile(f journalFile) error {
	var have [4]bool
	for i, p := range []string{f.Backup, f.Target, f.Staged, f.Trash} {
		ok, err := j.fileExists(p)
		if err != nil {
			return err
		}
		have[i] = ok
	}
	backup, target, staged, trash := have[0], have[1], have[2], have[3]
	switch {
	case !f.Existed:
		if !staged && target {
			return j.move(f.Target, f.Trash)
		}
	case !target && backup:
		// Interrupted pair of renames, including earlier journals.
		return j.move(f.Backup, f.Target)
	case !target || (!backup && !staged && !trash):
		return fmt.Errorf("selfupdate: cannot restore %s without its backup", f.Target)
	case staged:
		// The target is still old. A backup copy may be incomplete.
		// Leave both names for cleanup so another interruption is safe.
		return nil
	case backup && !trash:
		return j.replaceExisting(f.Target, f.Trash, f.Backup)
	case backup:
		// A previous attempt started preserving the new file. Even a
		// partial trash copy suffices as a marker. Persist its name before
		// consuming the backup.
		if err := j.filesystem().SyncDir(j.dir(f.Trash)); err != nil {
			return err
		}
		return j.move(f.Backup, f.Target)
	}
	// A previous rename may have succeeded but failed to sync.
	return j.filesystem().SyncDir(j.dir(f.Target))
}

// beginCleanup records the final state before any backup is deleted.
func (j Journal) beginCleanup(st *journalState) error {
	if st.Phase != phaseCleanup {
		st.Phase = phaseCleanup
		if st.Result == "" {
			st.Result = resultCommitted
		}
		return j.save(st)
	}
	return nil
}

// cleanup marks the update as finished and deletes what it left: backups
// (after a commit), trash and staged files. What cannot be deleted yet,
// such as a running executable on Windows, stays listed and is deleted by
// a later call.
func (j Journal) cleanup(st *journalState) error {
	if err := j.beginCleanup(st); err != nil {
		return err
	}
	left := false
	for _, f := range st.Files {
		for _, p := range []string{f.Backup, f.Trash, f.Staged} {
			if p == "" {
				continue
			}
			if j.removeAll(p) != nil {
				left = true
			} else {
				step("removed " + j.base(p))
			}
		}
		if f.Target != "" {
			if err := j.filesystem().SyncDir(j.dir(f.Target)); err != nil {
				return err
			}
		}
	}
	if left {
		return nil
	}
	if err := j.keepRecord(st); err != nil {
		return err
	}
	return j.remove()
}

// Peek reports the state of the journal without changing it or taking
// its lock: [StatusIdle], [StatusCleanup], [StatusPending] or
// [StatusInProgress]. It suits status displays and checks before starting
// expensive work.
func (j Journal) Peek() (Outcome, error) {
	st, ok, err := j.load()
	if err != nil || !ok {
		return Outcome{Status: StatusIdle}, err
	}
	out := st.outcome()
	switch st.Phase {
	case phaseCleanup:
		return Outcome{Status: StatusCleanup}, nil
	case phasePending:
		out.Status = StatusPending
	case phaseStaging, phaseApplying, phaseRestoring:
		out.Status = StatusInProgress
	default:
		return Outcome{Status: StatusIdle}, fmt.Errorf("%w: %s: unknown phase %q", ErrCorruptJournal, j.Path, st.Phase)
	}
	return out, nil
}

// Recover finishes or undoes whatever an earlier update left, without
// counting a start of a pending update:
//
//   - an update interrupted while files were being swapped or restored is
//     undone (StatusRolledBack);
//   - files staged by a process that died before swapping them are deleted;
//   - leftovers from finished updates are deleted;
//   - a pending update is reported (StatusPending) and left alone.
//
// It returns [ErrBusy] while a live [Staged] (in this or another process)
// holds the journal, which with [Updater] includes the download. An absent journal requires no write access.
func (j Journal) Recover(ctx context.Context) (Outcome, error) {
	return j.recover(ctx, 0)
}

// Startup is [Journal.Recover] for a real start of the program, the kind
// that may confirm an update: it also counts the start of a pending
// update, and rolls the update back once maxBoots counted starts passed
// without [Journal.Commit] (zero means one: the first counted start must
// commit). Use Recover instead for runs that do not exercise the program,
// such as printing its version, so they do not use up the allowance.
func (j Journal) Startup(ctx context.Context, maxBoots int) (Outcome, error) {
	return j.recover(ctx, max(maxBoots, 1))
}

// sweepLocks removes lock files a crashed process left behind. Taking and
// releasing a free lock deletes its file; a held lock is left to its owner.
func (j Journal) sweepLocks(ctx context.Context) {
	for _, name := range []string{j.opLock(), j.stageLock()} {
		if _, err := j.filesystem().Stat(name); err != nil {
			continue
		}
		if l, err := j.tryLock(ctx, name); err == nil {
			closeQuietly(l)
		}
	}
}

func (j Journal) recover(ctx context.Context, maxBoots int) (Outcome, error) {
	if !j.exists() {
		j.sweepLocks(ctx)
		return Outcome{Status: StatusIdle}, nil
	}
	var out Outcome
	err := j.withLock(ctx, func() error {
		st, ok, err := j.load()
		if err != nil || !ok {
			return err
		}
		out = st.outcome()
		switch st.Phase {
		case phaseCleanup:
			out = Outcome{}
			return j.cleanup(&st)
		case phaseStaging:
			sl, err := j.tryLock(ctx, j.stageLock())
			if errors.Is(err, fs.ErrExist) {
				return ErrBusy
			}
			if err != nil {
				return err
			}
			defer closeQuietly(sl)
			out = Outcome{}
			return j.dropStaging(&st, ReasonInterrupted)
		case phasePending:
			if maxBoots == 0 {
				out.Status = StatusPending
				return nil
			}
			if st.Boots < maxBoots {
				st.Boots++
				out.Boots, out.Status = st.Boots, StatusPending
				return j.save(&st)
			}
			st.Cause = RollbackUnconfirmed
		case phaseApplying:
			st.Cause = RollbackInterrupted
		case phaseRestoring:
			if st.Cause == RollbackNone {
				st.Cause = RollbackInterrupted
			}
		default:
			return fmt.Errorf("%w: %s: unknown phase %q", ErrCorruptJournal, j.Path, st.Phase)
		}
		if err := j.restore(&st); err != nil {
			return err
		}
		out.Status, out.Cause = StatusRolledBack, st.Cause
		return nil
	})
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			// Leftovers of a finished update that this process may not
			// delete are left to a process that may.
			if peek, perr := j.Peek(); perr == nil && (peek.Status == StatusIdle || peek.Status == StatusCleanup) {
				return Outcome{Status: StatusIdle}, nil
			}
		}
		return Outcome{Status: StatusIdle}, err
	}
	j.sweepLocks(ctx)
	return out, nil
}

// Commit confirms a pending update: the backups are deleted and the
// update can no longer be rolled back.
// Once commitment is recorded, a cleanup error does not undo it;
// [Journal.Recover] can finish cleanup.
func (j Journal) Commit(ctx context.Context) error {
	if !j.exists() {
		return ErrNotPending
	}
	return j.withLock(ctx, func() error {
		st, ok, err := j.load()
		if err != nil {
			return err
		}
		if !ok || st.Phase != phasePending {
			return ErrNotPending
		}
		return j.cleanup(&st)
	})
}

// Rollback undoes a pending or interrupted update now, restoring the
// replaced files. The running process still runs the code it started
// with; restart it.
func (j Journal) Rollback(ctx context.Context) error {
	if !j.exists() {
		return ErrNotPending
	}
	return j.withLock(ctx, func() error {
		st, ok, err := j.load()
		if err != nil {
			return err
		}
		if !ok || (st.Phase != phasePending && st.Phase != phaseApplying && st.Phase != phaseRestoring) {
			return ErrNotPending
		}
		if st.Cause == RollbackNone {
			st.Cause = RollbackRequested
		}
		return j.restore(&st)
	})
}

// CheckWritable reports whether files can be created and renamed in dir,
// as replacing a file there requires.
func CheckWritable(dir string) error {
	return (Journal{}).checkWritable(dir)
}

func (j Journal) checkWritable(dir string) error {
	fsys := j.filesystem()
	for {
		name := j.join(dir, ".selfupdate-probe-"+rand.Text())
		f, err := fsys.Create(name, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("selfupdate: directory %s is not writable: %w", dir, err)
		}
		if err := f.Close(); err != nil {
			return errors.Join(err, fsys.Remove(name))
		}
		moved := name + ".renamed"
		if err := fsys.Replace(name, moved); err != nil {
			return errors.Join(fmt.Errorf("selfupdate: cannot rename in %s: %w", dir, err), fsys.Remove(name))
		}
		return fsys.Remove(moved)
	}
}
