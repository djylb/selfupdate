package selfupdate

import (
	"errors"
	"math"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestFailureDelayMatchesPersistentAttempts(t *testing.T) {
	u := new(Updater)
	const limit = 7 * 24 * time.Hour
	for _, attempts := range []int{-1, 0, 1, 2, 3, 4, 5, 6, 50, math.MaxInt} {
		want := time.Hour
		for i := 1; i < attempts && want < limit; i++ {
			want *= 4
		}
		want = min(want, limit)
		if got := u.backoff(attempts); got != want {
			t.Errorf("attempt %d: delay = %v, want %v", attempts, got, want)
		}
	}
}

func TestPublishedStateFailureKeepsPreviousFile(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "state")
	must(t, (Journal{}).publish(name, []byte("previous")))
	testHookRename = func(_, _ string) error { return errInjected }
	t.Cleanup(func() { testHookRename = nil })
	if err := (Journal{}).publish(name, []byte("next")); !errors.Is(err, errInjected) {
		t.Fatalf("publication error = %v", err)
	}
	if got := readFile(t, name); got != "previous" {
		t.Fatalf("state = %q", got)
	}
	if actual := listDir(t, dir); !slices.Equal(actual, []string{"state"}) {
		t.Fatalf("files after failed publication = %v", actual)
	}
}
