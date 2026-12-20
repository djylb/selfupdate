package selfupdate

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/djylb/lifecycle/rt"
)

// auditPendingFailureFS fails one publication, after all installation
// renames but before the final record replaces the applying record.
type auditPendingFailureFS struct {
	*rt.MemoryFS
	failure      error
	failurePhase string
	failed       bool
}

func (f *auditPendingFailureFS) Replace(from, to string) error {
	if to == "journal" && !f.failed {
		data, err := f.ReadFile(from)
		if err == nil {
			var st journalState
			if json.Unmarshal(data, &st) == nil && st.Phase == f.failurePhase {
				f.failed = true
				return f.failure
			}
		}
	}
	return f.MemoryFS.Replace(from, to)
}

func TestAuditFinalPublicationFailureRestoresFiles(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(map[bool]string{false: "immediate", true: "pending"}[pending], func(t *testing.T) {
			auditFinalPublicationFailure(t, pending)
		})
	}
}

func auditFinalPublicationFailure(t *testing.T, pending bool) {
	t.Helper()
	for _, staged := range []bool{false, true} {
		t.Run(map[bool]string{false: "Replace", true: "Staged.Replace"}[staged], func(t *testing.T) {
			injected := errors.New("injected final publication failure")
			phase := phaseCleanup
			if pending {
				phase = phasePending
			}
			f := &auditPendingFailureFS{MemoryFS: new(rt.MemoryFS), failure: injected, failurePhase: phase}
			j := Journal{FS: f, Path: "journal"}
			must(t, f.WriteFile("app", []byte("old"), 0o755))
			opts := ReplaceOptions{Pending: pending, Operation: Operation{ID: "audit-final"}}
			var err error
			if staged {
				s, serr := j.Stage(t.Context(), opts, "app")
				must(t, serr)
				defer func() { must(t, s.Abort(t.Context(), ReasonReplace)) }()
				must(t, f.WriteFile(s.Paths()[0], []byte("new"), 0o755))
				err = s.Replace(t.Context())
			} else {
				must(t, f.WriteFile("app.next", []byte("new"), 0o755))
				err = j.Replace(t.Context(), []Replacement{{Target: "app", Staged: "app.next"}}, opts)
			}
			if !errors.Is(err, injected) || !f.failed {
				t.Fatalf("Replace = %v, injected = %v", err, f.failed)
			}
			data, err := f.ReadFile("app")
			if err != nil || string(data) != "old" {
				t.Fatalf("failed Replace left %q, %v; want old files before returning", data, err)
			}
			out, err := j.Operation(opts.Operation.ID)
			if err != nil || out.Phase != PhaseFailed || out.Reason != ReasonReplace {
				t.Fatalf("operation after failure = %+v, %v", out, err)
			}
			f.Crash()
			_, err = j.Recover(t.Context())
			must(t, err)
			data, err = f.ReadFile("app")
			if err != nil || string(data) != "old" {
				t.Fatalf("recovery after failed Replace = %q, %v", data, err)
			}
		})
	}
}

func TestAuditDirectReplaceRespectsActionLock(t *testing.T) {
	f := new(rt.MemoryFS)
	j := Journal{FS: f, Path: "journal"}
	must(t, f.WriteFile("app", []byte("old"), 0o755))
	must(t, f.WriteFile("app.next", []byte("new"), 0o755))
	// runAction owns exactly this lock while its installer callback runs.
	l, err := j.tryLock(t.Context(), j.stageLock())
	must(t, err)
	defer closeQuietly(l)
	err = j.Replace(t.Context(), []Replacement{{Target: "app", Staged: "app.next"}}, ReplaceOptions{})
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("Replace while an action owns the installation = %v; want ErrBusy", err)
	}
	data, err := f.ReadFile("app")
	if err != nil || string(data) != "old" {
		t.Fatalf("active install changed to %q, %v", data, err)
	}
}

func TestAuditStageOwnsOperationMetadata(t *testing.T) {
	f := new(rt.MemoryFS)
	j := Journal{FS: f, Path: "journal"}
	meta := map[string]string{"request": "original"}
	opts := ReplaceOptions{Pending: true, Operation: Operation{ID: "audit-meta", Meta: meta}}
	s, err := j.Stage(t.Context(), opts, "app")
	must(t, err)
	defer func() { must(t, s.Abort(t.Context(), "test ended")) }()
	accepted, err := j.Operation(opts.Operation.ID)
	must(t, err)
	if accepted.Operation.Meta["request"] != "original" {
		t.Fatalf("accepted metadata = %v", accepted.Operation.Meta)
	}
	// The input is reused only after Stage has returned. The accepted
	// operation must keep the metadata it already recorded.
	meta["request"] = "next request"
	must(t, f.WriteFile(s.Paths()[0], []byte("new"), 0o755))
	must(t, s.Replace(t.Context()))
	pending, err := j.Operation(opts.Operation.ID)
	must(t, err)
	if pending.Operation.Meta["request"] != "original" {
		t.Fatalf("pending metadata changed after Stage returned: %v", pending.Operation.Meta)
	}
}
