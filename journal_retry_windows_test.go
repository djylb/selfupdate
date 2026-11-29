//go:build windows

package selfupdate

import (
	"context"
	"errors"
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
	go func() { done <- journal.rename("source", "destination") }()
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
	if err := journal.rename("source", "destination"); !errors.Is(err, errInjected) {
		t.Fatalf("non-transient rename = %v", err)
	}
	if deadlines := clock.Deadlines(); len(deadlines) != 0 {
		t.Fatalf("non-transient rename left timers: %v", deadlines)
	}
}

type testRenameError struct{ cause error }

func (e *testRenameError) Error() string { return e.cause.Error() }
func (e *testRenameError) Unwrap() error { return e.cause }
