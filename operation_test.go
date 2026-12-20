package selfupdate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func wantOp(t *testing.T, j Journal, id string, phase OperationPhase) OperationStatus {
	t.Helper()
	got, err := j.Operation(id)
	if err != nil || got.Phase != phase || got.Operation.ID != id {
		t.Fatalf("operation %q: %+v %v, want %v", id, got, err, phase)
	}
	return got
}

// TestOperationLifecycle follows a recorded update through restarts: each
// step reads the journal afresh, as a new process does.
func TestOperationLifecycle(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	must(t, os.WriteFile(app, []byte("old"), 0o755))
	j := testJournal(t, app)
	if _, err := j.Operation("op-1"); !errors.Is(err, ErrUnknownOperation) {
		t.Fatalf("before: %v", err)
	}
	op := Operation{ID: "op-1", Meta: map[string]string{"gen": "7"}}
	s, err := j.Stage(bg, ReplaceOptions{Operation: op, Version: "2", Previous: "1", Pending: true}, app)
	must(t, err)
	got := wantOp(t, j, "op-1", PhaseAccepted)
	if got.Version != "2" || got.Previous != "1" || got.Operation.Meta["gen"] != "7" {
		t.Fatalf("accepted: %+v", got)
	}
	must(t, os.WriteFile(s.Paths()[0], []byte("new"), 0o755))
	must(t, s.Replace(bg))
	if got := wantOp(t, j, "op-1", PhasePending); got.Boots != 0 {
		t.Fatalf("installed: %+v", got)
	}

	restarted := testJournal(t, app)
	out, err := restarted.Startup(bg, 3)
	if err != nil || out.Status != StatusPending || out.Operation.ID != "op-1" {
		t.Fatalf("startup: %+v %v", out, err)
	}
	if got := wantOp(t, restarted, "op-1", PhasePending); got.Boots != 1 {
		t.Fatalf("boot pending: %+v", got)
	}
	must(t, restarted.Commit(bg))
	wantOp(t, testJournal(t, app), "op-1", PhaseCommitted)

	// An update without an ID keeps the last record; a recorded one replaces it.
	must(t, j.Replace(bg, []Replacement{stage(t, app, "v3")}, ReplaceOptions{}))
	wantOp(t, j, "op-1", PhaseCommitted)
	must(t, j.Replace(bg, []Replacement{stage(t, app, "v4")}, ReplaceOptions{Operation: Operation{ID: "op-2"}}))
	wantOp(t, j, "op-2", PhaseCommitted)
	if _, err := j.Operation("op-1"); !errors.Is(err, ErrUnknownOperation) {
		t.Fatalf("replaced record: %v", err)
	}
	if _, err := j.Operation(""); !errors.Is(err, ErrUnknownOperation) {
		t.Fatalf("empty id: %v", err)
	}
}

func TestOperationRolledBack(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	must(t, os.WriteFile(app, []byte("old"), 0o755))
	j := testJournal(t, app)
	must(t, j.Replace(bg, []Replacement{stage(t, app, "new")}, ReplaceOptions{Operation: Operation{ID: "r"}, Pending: true}))
	for range 2 {
		_, err := j.Startup(bg, 1)
		must(t, err)
	}
	if got := wantOp(t, j, "r", PhaseRolledBack); got.Cause != RollbackUnconfirmed {
		t.Fatalf("rolled back: %+v", got)
	}
	if readFile(t, app) != "old" {
		t.Fatal("not restored")
	}
}

func TestOperationFailed(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	must(t, os.WriteFile(app, []byte("old"), 0o755))
	j := testJournal(t, app)

	s, err := j.Stage(bg, ReplaceOptions{Operation: Operation{ID: "abort"}}, app)
	must(t, err)
	must(t, s.Abort(bg, "download"))
	if got := wantOp(t, j, "abort", PhaseFailed); got.Reason != "download" {
		t.Fatalf("aborted: %+v", got)
	}

	// A stager that dies leaves the record to recovery.
	s, err = j.Stage(bg, ReplaceOptions{Operation: Operation{ID: "dead"}}, app)
	must(t, err)
	s.end()
	_, err = j.Recover(bg)
	must(t, err)
	if got := wantOp(t, j, "dead", PhaseFailed); got.Reason != ReasonInterrupted {
		t.Fatalf("interrupted: %+v", got)
	}

	// A failed swap is undone and recorded as failed, not rolled back.
	b := filepath.Join(dir, "b")
	testHookRename = func(from, to string) error {
		if filepath.Base(to) == "b" && filepath.Base(from) != "b"+backupSuffix {
			return errors.New("injected")
		}
		return nil
	}
	defer func() { testHookRename = nil }()
	set := []Replacement{stage(t, app, "new"), stage(t, b, "new")}
	must(t, os.WriteFile(b, []byte("old b"), 0o644))
	if err := j.Replace(bg, set, ReplaceOptions{Operation: Operation{ID: "swap"}, Pending: true}); err == nil {
		t.Fatal("swap succeeded")
	}
	if got := wantOp(t, j, "swap", PhaseFailed); got.Reason != ReasonReplace {
		t.Fatalf("swap: %+v", got)
	}
	if readFile(t, app) != "old" {
		t.Fatal("not restored")
	}
}

func TestUpdaterRecordsOperation(t *testing.T) {
	dir := t.TempDir()
	u := memUpdater(t, dir, manifestOf("app", dataRel("2.0.0")), "1.0.0")
	p, err := u.Check(bg)
	must(t, err)
	must(t, u.Apply(bg, p.Candidate, Operation{ID: "u1"}))
	j, err := u.journal()
	must(t, err)
	if got := wantOp(t, j, "u1", PhasePending); got.Version != "2.0.0" || got.Previous != "1.0.0" || got.Digest == "" {
		t.Fatalf("applied: %+v", got)
	}
}

func TestOperationRequestedRollbackAndInstall(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	must(t, os.WriteFile(app, []byte("old"), 0o755))
	j := testJournal(t, app)
	must(t, j.Replace(bg, []Replacement{stage(t, app, "new")}, ReplaceOptions{Operation: Operation{ID: "rb"}, Pending: true}))
	must(t, j.Rollback(bg))
	if got := wantOp(t, j, "rb", PhaseRolledBack); got.Cause != RollbackRequested {
		t.Fatalf("rollback: %+v", got)
	}

	u := memUpdater(t, t.TempDir(), manifestOf("app", dataRel("2.0.0")), "1.0.0")
	p, err := u.Check(bg)
	must(t, err)
	u.DryRun = true
	must(t, u.Install(bg, p.Candidate, Operation{ID: "dry"}))
	uj, err := u.journal()
	must(t, err)
	if _, err := uj.Operation("dry"); !errors.Is(err, ErrUnknownOperation) {
		t.Fatalf("dry run recorded: %v", err)
	}
	u.DryRun = false
	must(t, u.Install(bg, p.Candidate, Operation{ID: "inst"}))
	wantOp(t, uj, "inst", PhaseCommitted)
}

func TestOperationCorruptRecord(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	j := testJournal(t, app)
	must(t, os.WriteFile(j.recordPath(), []byte(`{"phase":"pending","op":{"id":"x"}}`), 0o644))
	if _, err := j.Operation("x"); !errors.Is(err, ErrCorruptJournal) {
		t.Fatalf("corrupt: %v", err)
	}
}
