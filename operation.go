package selfupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
)

// OperationPhase is where a recorded update stands; see [Journal.Operation].
type OperationPhase int

// The phases of an operation. Accepted, Installing and Pending are passed
// through in this order; Committed, RolledBack and Failed are final.
const (
	// PhaseAccepted means the update is recorded and its files are being
	// prepared; nothing is installed yet.
	PhaseAccepted OperationPhase = iota
	// PhaseInstalling means files are being swapped or restored right
	// now, or a swap was interrupted and awaits recovery.
	PhaseInstalling
	// PhasePending means the new version is installed and awaits
	// [Journal.Commit]; Boots counts its starts so far.
	PhasePending
	// PhaseCommitted means the update was confirmed, or installed without
	// a confirmation step. It is final.
	PhaseCommitted
	// PhaseRolledBack means the installed update was undone, also after a
	// swap cut short by a crash (RollbackInterrupted); Cause says why. It
	// is final.
	PhaseRolledBack
	// PhaseFailed means the update ended before its new version could
	// run: preparing its files failed or was abandoned, or the swap
	// returned an error and was undone. Reason says why. It is final.
	PhaseFailed
)

// String returns "accepted", "installing", "pending", "committed",
// "rolled back" or "failed".
func (p OperationPhase) String() string {
	switch p {
	case PhaseAccepted:
		return "accepted"
	case PhaseInstalling:
		return "installing"
	case PhasePending:
		return "pending"
	case PhaseCommitted:
		return "committed"
	case PhaseRolledBack:
		return "rolled back"
	case PhaseFailed:
		return "failed"
	}
	return fmt.Sprintf("OperationPhase(%d)", int(p))
}

// Final reports whether p is a phase an operation never leaves.
func (p OperationPhase) Final() bool {
	return p == PhaseCommitted || p == PhaseRolledBack || p == PhaseFailed
}

// Reasons recorded by this package for [PhaseFailed]. [Staged.Abort] and
// [Updater] record others.
const (
	// ReasonInterrupted means the process preparing the files ended
	// before it swapped or abandoned them.
	ReasonInterrupted = "interrupted"
	// ReasonReplace means swapping the files failed and was undone.
	ReasonReplace = "replace"
)

// OperationStatus is the recorded state of an operation.
type OperationStatus struct {
	// Operation is the operation as passed in [ReplaceOptions].
	Operation Operation
	// Version, Previous and Digest are as passed in [ReplaceOptions].
	Version, Previous, Digest string
	// Reason says why the operation failed (PhaseFailed).
	Reason string
	// Phase says where the operation stands.
	Phase OperationPhase
	// Boots counts the starts of a pending update so far.
	Boots int
	// Cause says why the update was rolled back (PhaseRolledBack).
	Cause RollbackCause
}

// The results of a finished update, as recorded in the journal.
const (
	resultCommitted  = "committed"
	resultRolledBack = "rolled_back"
	resultFailed     = "failed"
)

// describe records opts in st.
func (st *journalState) describe(opts ReplaceOptions) {
	st.Version, st.Previous, st.Digest = opts.Version, opts.Previous, opts.Digest
	st.Op = nil
	if opts.Operation.ID != "" {
		op := Operation{ID: opts.Operation.ID, Meta: maps.Clone(opts.Operation.Meta)}
		st.Op = &op
	}
}

func (st *journalState) operation() Operation {
	if st.Op == nil {
		return Operation{}
	}
	return *st.Op
}

func (st *journalState) outcome() Outcome {
	return Outcome{Operation: st.operation(), Version: st.Version, Previous: st.Previous, Digest: st.Digest, Boots: st.Boots}
}

func (st *journalState) status() (OperationStatus, error) {
	out := OperationStatus{Operation: st.operation(), Version: st.Version, Previous: st.Previous, Digest: st.Digest,
		Boots: st.Boots, Cause: st.Cause}
	switch st.Phase {
	case phaseStaging:
		out.Phase = PhaseAccepted
	case phaseApplying, phaseRestoring:
		out.Phase = PhaseInstalling
	case phasePending:
		out.Phase = PhasePending
	case phaseCleanup, phaseDone:
		switch st.Result {
		case resultCommitted:
			out.Phase = PhaseCommitted
		case resultRolledBack:
			out.Phase = PhaseRolledBack
		case resultFailed:
			out.Phase, out.Reason = PhaseFailed, st.Reason
		default:
			return OperationStatus{}, fmt.Errorf("%w: unknown result %q", ErrCorruptJournal, st.Result)
		}
	default:
		return OperationStatus{}, fmt.Errorf("%w: unknown phase %q", ErrCorruptJournal, st.Phase)
	}
	return out, nil
}

// recordPath is the file that keeps the last finished operation.
func (j Journal) recordPath() string { return j.Path + ".last" }

// keepRecord saves the finished update st as the last operation, before
// its journal goes away. An update without an operation ID leaves the
// record of an earlier one.
func (j Journal) keepRecord(st *journalState) error {
	if st.Op == nil {
		return nil
	}
	rec := journalState{Op: st.Op, Phase: phaseDone, Result: st.Result, Reason: st.Reason,
		Version: st.Version, Previous: st.Previous, Digest: st.Digest, Cause: st.Cause, Boots: st.Boots}
	data, err := json.Marshal(&rec)
	if err != nil {
		return err
	}
	return j.publish(j.recordPath(), data)
}

// Operation reports the state of the operation id: the update in progress
// or the last finished one, also after a restart. It changes nothing and
// takes no lock, as [Journal.Peek]. Other operations return
// [ErrUnknownOperation].
func (j Journal) Operation(id string) (OperationStatus, error) {
	if id == "" {
		return OperationStatus{}, ErrUnknownOperation
	}
	// A finished update is recorded before its journal is removed, so
	// reading the journal first never misses it.
	st, ok, err := j.load()
	if err != nil {
		return OperationStatus{}, err
	}
	if ok && st.Op != nil && st.Op.ID == id {
		return st.status()
	}
	data, err := j.readFile(j.recordPath())
	if errors.Is(err, fs.ErrNotExist) {
		return OperationStatus{}, ErrUnknownOperation
	}
	if err != nil {
		return OperationStatus{}, err
	}
	var rec journalState
	if err := json.Unmarshal(data, &rec); err != nil || rec.Phase != phaseDone {
		return OperationStatus{}, fmt.Errorf("%w: %s", ErrCorruptJournal, j.recordPath())
	}
	if rec.Op == nil || rec.Op.ID != id {
		return OperationStatus{}, ErrUnknownOperation
	}
	return rec.status()
}
