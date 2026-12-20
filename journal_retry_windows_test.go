//go:build windows

package selfupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/timeshim"
)

func TestJournalRenameBackoff(t *testing.T) {
	clock := timeshim.NewFake(testNow)
	journal := Journal{Clock: clock, RenameRetry: 75 * time.Millisecond}
	called := make(chan time.Time, 4)
	locked := &testRenameError{cause: syscall.ERROR_ACCESS_DENIED}
	testHookRename = func(_, _ string) error {
		called <- clock.Now()
		return locked
	}
	t.Cleanup(func() { testHookRename = nil })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- journal.move("source", "destination") }()
	for _, d := range []int{10, 20, 40, 5} {
		at := clock.Now().Add(time.Duration(d) * time.Millisecond)
		if err := clock.WaitDeadline(ctx, at); err != nil {
			clock.Advance(time.Hour)
			workerErr := <-done
			t.Fatalf("timer was not armed: %v (worker: %v)", err, workerErr)
		}
		clock.AdvanceTo(at)
	}
	if err := <-done; !errors.Is(err, locked) {
		t.Fatalf("last error = %v", err)
	}
	close(called)
	var got []int
	for at := range called {
		got = append(got, int(at.Sub(testNow)/time.Millisecond))
	}
	if !slices.Equal(got, []int{0, 10, 30, 70}) {
		t.Fatalf("attempt times (ms) = %v", got)
	}

	testHookRename = func(_, _ string) error { return errInjected }
	if err := journal.move("source", "destination"); !errors.Is(err, errInjected) {
		t.Fatalf("non-transient rename = %v", err)
	}
	if deadlines := clock.Deadlines(); len(deadlines) != 0 {
		t.Fatalf("non-transient rename left timers: %v", deadlines)
	}
}

type testRenameError struct{ cause error }

func (e *testRenameError) Error() string { return e.cause.Error() }
func (e *testRenameError) Unwrap() error { return e.cause }

// A transient failure of the second rename must not leave the path
// vacant for the duration of the backoff.
func TestRetryWithTargetInPlace(t *testing.T) {
	app, err := filepath.Abs(filepath.Join(t.TempDir(), "app"))
	must(t, err)
	must(t, os.WriteFile(app, []byte("old"), 0o755))
	j := JournalFor(app)
	r := stage(t, app, "new")
	clock := timeshim.NewFake(testNow)
	j.Clock = clock
	failed := false
	testHookRename = func(from, _ string) error {
		if from == r.Staged && !failed {
			failed = true
			return errSharingViolation
		}
		return nil
	}
	t.Cleanup(func() { testHookRename = nil })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- j.Replace(ctx, []Replacement{r}, ReplaceOptions{}) }()
	deadline := clock.Now().Add(10 * time.Millisecond)
	waitErr := clock.WaitDeadline(ctx, deadline)
	data, readErr := os.ReadFile(app)
	clock.AdvanceTo(deadline)
	err = <-done
	must(t, waitErr)
	must(t, readErr)
	must(t, err)
	if string(data) != "old" || readFile(t, app) != "new" {
		t.Fatal("target missing or wrong during retry")
	}
}
