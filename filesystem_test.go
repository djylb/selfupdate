package selfupdate

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/djylb/lifecycle/rt"
)

// wasmLocks gives fixtures in distinct temporary directories one shared lock
// namespace. File data and directory sync still use the real filesystem.
var wasmLocks rt.MemoryFS

type wasmTestFS struct{ osFilesystem }

func (wasmTestFS) Lock(name string) (io.Closer, error) {
	name = strings.TrimPrefix(name, "/")
	if err := wasmLocks.MkdirAll(path.Dir(name), 0o700); err != nil {
		return nil, err
	}
	return wasmLocks.Lock(name)
}

func testDisk(t *testing.T, name string) Journal {
	t.Helper()
	j := Journal{Path: name}
	if runtime.GOOS == "js" {
		j.FS = wasmTestFS{}
	}
	return j
}

func testJournal(t *testing.T, target string) Journal {
	t.Helper()
	return testDisk(t, JournalFor(target).Path)
}

func testFileState(t *testing.T, name string) State {
	t.Helper()
	if runtime.GOOS != "js" {
		return FileState(name)
	}
	return fileState{journal: testDisk(t, name)}
}

type recordingFS struct {
	*rt.MemoryFS
	locked   []string
	synced   []string
	replaced [][2]string
}

func (f *recordingFS) Lock(name string) (io.Closer, error) {
	f.locked = append(f.locked, name)
	return f.MemoryFS.Lock(name)
}

func (f *recordingFS) Replace(from, to string) error {
	f.replaced = append(f.replaced, [2]string{from, to})
	return f.MemoryFS.Replace(from, to)
}

func (f *recordingFS) SyncDir(name string) error {
	f.synced = append(f.synced, name)
	return f.MemoryFS.SyncDir(name)
}

func TestJournalFilesystem(t *testing.T) {
	backend := &recordingFS{MemoryFS: new(rt.MemoryFS)}
	must(t, backend.MkdirAll("app", 0o755))
	target := "app/bin"
	must(t, backend.WriteFile(target, []byte("old"), 0o644))
	j := JournalFor(target)
	j.FS = backend

	s, err := j.Stage(t.Context(), ReplaceOptions{Pending: true}, target)
	must(t, err)
	if _, err := j.Startup(t.Context(), 1); !errors.Is(err, ErrBusy) {
		t.Fatalf("live staging: %v", err)
	}
	must(t, backend.WriteFile(s.Paths()[0], []byte("new"), 0o644))
	must(t, s.Replace(t.Context()))
	if got, err := backend.ReadFile(target); string(got) != "new" || err != nil {
		t.Fatalf("installed %q", got)
	}
	must(t, j.Rollback(t.Context()))
	if got, err := backend.ReadFile(target); string(got) != "old" || err != nil {
		t.Fatalf("restored %q", got)
	}
	if !slices.Contains(backend.locked, "app/bin.selfupdate.json.stage.lock") ||
		!slices.Contains(backend.locked, "app/bin.selfupdate.json.lock") ||
		slices.Contains(backend.replaced, [2]string{target, target + backupSuffix}) ||
		!slices.Contains(backend.replaced, [2]string{target + backupSuffix, target}) ||
		!slices.Contains(backend.synced, "app") {
		t.Fatalf("filesystem operations: locks %v, replacements %v, syncs %v", backend.locked, backend.replaced, backend.synced)
	}
	outside := "../outside"
	if _, err := j.Stage(t.Context(), ReplaceOptions{}, outside); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("target outside filesystem root: %v", err)
	}
	j.Path = outside
	if _, err := j.Stage(t.Context(), ReplaceOptions{}, target); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("journal outside filesystem root: %v", err)
	}
}

func TestUpdaterFilesystem(t *testing.T) {
	backend := new(rt.MemoryFS)
	u := memUpdater(t, t.TempDir(), manifestOf("app", dataRel("2.0.0")), "1.0.0")
	u.Journal = Journal{FS: backend, Path: "update.json"}
	u.State = nil
	u.Files = []File{{Target: "target"}}
	must(t, backend.WriteFile("target", []byte("old"), 0o644))
	plan, err := u.Update(t.Context(), Operation{})
	must(t, err)
	if plan.Candidate == nil {
		t.Fatal("no candidate")
	}
	got, err := backend.ReadFile("target")
	must(t, err)
	if string(got) != "2.0.0" {
		t.Fatalf("target = %q", got)
	}
	must(t, u.Journal.Rollback(t.Context()))
	got, err = backend.ReadFile("target")
	must(t, err)
	if string(got) != "old" {
		t.Fatalf("restored target = %q", got)
	}
}

func TestRecoverStagedFilesystemDirectory(t *testing.T) {
	backend := new(rt.MemoryFS)
	j := Journal{FS: backend, Path: "update.json"}
	s, err := j.Stage(t.Context(), ReplaceOptions{}, "assets[old]")
	must(t, err)
	staged := s.Paths()[0]
	child := path.Join(staged, "nested")
	must(t, backend.MkdirAll(child, 0o755))
	must(t, backend.WriteFile(path.Join(child, "asset"), []byte("new"), 0o644))
	s.end() // Leave the staging record behind as a dead stager would.
	out, err := j.Startup(t.Context(), 1)
	must(t, err)
	if out.Status != StatusIdle {
		t.Fatalf("startup = %v", out.Status)
	}
	if _, err := backend.Stat(staged); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("staging directory remains: %v", err)
	}
}

func TestOSFilesystemRenameNoReplace(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	must(t, os.WriteFile(a, []byte("a"), 0o600))
	must(t, os.WriteFile(b, []byte("b"), 0o600))
	if err := (osFilesystem{}).RenameNoReplace(a, b); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("existing target: %v", err)
	}
	must(t, os.Remove(b))
	must(t, (osFilesystem{}).RenameNoReplace(a, b))
	if data, err := os.ReadFile(b); err != nil || string(data) != "a" {
		t.Fatalf("moved file: %q %v", data, err)
	}
	if _, err := os.Stat(a); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("source remains: %v", err)
	}
}

// Crash discards unsynced file contents and directory entries. Keep the
// journal outside the installation directory so syncing one cannot mask
// a missing sync of the other.
func TestJournalPowerLoss(t *testing.T) {
	for _, op := range []string{"replace", "rollback"} {
		t.Run(op, func(t *testing.T) {
			for n := 1; ; n++ {
				f := new(rt.MemoryFS)
				must(t, f.MkdirAll("bin", 0o755))
				must(t, f.SyncDir("."))
				j := Journal{FS: f, Path: "journal"}
				const target = "bin/app"
				must(t, f.WriteFile(target, []byte("old"), 0o755))
				s, err := j.Stage(t.Context(), ReplaceOptions{Pending: true}, target)
				must(t, err)
				staged, err := f.Create(s.Paths()[0], 0o755)
				must(t, err)
				_, err = io.WriteString(staged, "new")
				must(t, err)
				must(t, staged.Close()) // leave syncing to Replace
				run := func() error { return s.Replace(t.Context()) }
				if op == "rollback" {
					must(t, run())
					run = func() error { return j.Rollback(t.Context()) }
				}
				stopped := crashAtStep(t, n, run)
				f.Crash()
				data, err := f.ReadFile(target)
				if err != nil || string(data) != "old" && string(data) != "new" {
					t.Fatalf("after %d (%s): %q, %v", n, stopped, data, err)
				}
				out, err := j.Startup(t.Context(), 1)
				must(t, err)
				want := "old"
				if out.Status == StatusPending {
					want = "new"
					must(t, j.Commit(t.Context()))
				}
				f.Crash()
				data, err = f.ReadFile(target)
				if err != nil || string(data) != want {
					t.Fatalf("recovery at %d (%s): %q, %v, want %q", n, stopped, data, err, want)
				}
				names, err := f.Glob("bin/*")
				must(t, err)
				if j.exists() || !slices.Equal(names, []string{target}) {
					t.Fatalf("leftovers at %d (%s): %v", n, stopped, names)
				}
				if stopped == "" {
					break
				}
			}
		})
	}
}
