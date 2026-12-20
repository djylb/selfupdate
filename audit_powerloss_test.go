package selfupdate

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/djylb/lifecycle/rt"
)

// Exercise all existing journal step hooks for a mixed replacement set:
// an existing executable, a newly installed file, and a whole directory,
// with the journal in another directory. Crash drops unsynced state.
func TestAuditPowerLossMixedReplacementSet(t *testing.T) {
	for _, operation := range []string{"replace", "rollback", "install"} {
		t.Run(operation, func(t *testing.T) {
			for n := 1; n < 200; n++ {
				f := new(rt.MemoryFS)
				for _, dir := range []string{"meta", "bin", "data", "assets"} {
					must(t, f.MkdirAll(dir, 0o755))
				}
				must(t, f.SyncDir("."))
				must(t, f.WriteFile("bin/app", []byte("old-app"), 0o755))
				must(t, f.WriteFile("assets/entry", []byte("old-assets"), 0o644))
				j := Journal{FS: f, Path: "meta/journal"}
				s, err := j.Stage(t.Context(), ReplaceOptions{Pending: operation != "install"}, "bin/app", "data/new", "assets")
				must(t, err)
				paths := s.Paths()
				must(t, f.WriteFile(paths[0], []byte("new-app"), 0o755))
				must(t, f.WriteFile(paths[1], []byte("new-data"), 0o644))
				must(t, f.MkdirAll(paths[2], 0o755))
				must(t, f.WriteFile(paths[2]+"/entry", []byte("new-assets"), 0o644))
				must(t, f.SyncDir(paths[2]))
				run := func() error { return s.Replace(t.Context()) }
				if operation == "rollback" {
					must(t, run())
					run = func() error { return j.Rollback(t.Context()) }
				}
				stopped := crashAtStep(t, n, run)
				f.Crash()
				out, err := j.Startup(t.Context(), 1)
				if err != nil {
					t.Fatalf("boundary %d (%s): recovery: %v", n, stopped, err)
				}
				generation := "old"
				if out.Status == StatusPending {
					generation = "new"
					must(t, j.Commit(t.Context()))
				} else if operation == "install" && out.Status == StatusIdle {
					// A completed immediate commit is idle after cleanup.
					// Whatever side of the commit boundary survived, all
					// targets must belong to that same generation.
					data, rerr := f.ReadFile("bin/app")
					must(t, rerr)
					if string(data) == "new-app" {
						generation = "new"
					}
				}
				for repeat := range 2 {
					f.Crash()
					_, err = j.Recover(t.Context())
					must(t, err)
					for path, suffix := range map[string]string{"bin/app": "app", "assets/entry": "assets", "data/new": "data"} {
						data, rerr := f.ReadFile(path)
						if path == "data/new" && generation == "old" {
							if !errors.Is(rerr, fs.ErrNotExist) {
								t.Fatalf("boundary %d (%s), recovery %d: new file survived rollback: %q, %v", n, stopped, repeat, data, rerr)
							}
							continue
						}
						if rerr != nil || string(data) != generation+"-"+suffix {
							t.Fatalf("boundary %d (%s), recovery %d: %s = %q, %v; want %s", n, stopped, repeat, path, data, rerr, generation)
						}
					}
				}
				if stopped == "" {
					if operation == "install" && generation != "new" {
						t.Fatal("completed immediate installation did not keep the new files")
					}
					t.Logf("replayed %d %s interruption boundaries", n-1, operation)
					return
				}
			}
			t.Fatal("journal failed to finish within the boundary budget")
		})
	}
}
