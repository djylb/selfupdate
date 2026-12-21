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
	"testing"

	"github.com/djylb/lifecycle/rt"
)

func TestAuditCallerStagedDirectorySurvivesPowerLoss(t *testing.T) {
	for _, staged := range []bool{false, true} {
		t.Run(map[bool]string{false: "Replace", true: "Staged.Replace"}[staged], func(t *testing.T) {
			f := new(rt.MemoryFS)
			must(t, f.MkdirAll("meta", 0o755))
			must(t, f.MkdirAll("assets/sub", 0o755))
			must(t, f.SyncDir("."))
			must(t, f.SyncDir("assets"))
			must(t, f.WriteFile("assets/sub/entry", []byte("old"), 0o644))
			j := Journal{FS: f, Path: "meta/journal"}
			stagedPath := "assets.next"
			var s *Staged
			if staged {
				var err error
				s, err = j.Stage(t.Context(), ReplaceOptions{}, "assets")
				must(t, err)
				defer func() { must(t, s.Abort(t.Context(), "test ended")) }()
				stagedPath = s.Paths()[0]
			}
			must(t, f.MkdirAll(stagedPath+"/sub", 0o755))
			for rel, data := range map[string]string{"entry": "new-root", "sub/entry": "new-nested"} {
				file, err := f.Create(stagedPath+"/"+rel, 0o644)
				must(t, err)
				_, err = io.WriteString(file, data)
				must(t, err)
				must(t, file.Close()) // callers wrote and closed; Replace must sync.
			}
			if staged {
				must(t, s.Replace(t.Context()))
			} else {
				must(t, j.Replace(t.Context(), []Replacement{{Target: "assets", Staged: stagedPath}}, ReplaceOptions{}))
			}
			f.Crash()
			_, err := j.Recover(t.Context())
			must(t, err)
			for rel, want := range map[string]string{"entry": "new-root", "sub/entry": "new-nested"} {
				data, err := f.ReadFile("assets/" + rel)
				if err != nil || string(data) != want {
					t.Errorf("committed directory lost %s after power loss: %q, %v; want %q", rel, data, err, want)
				}
			}
		})
	}
}

type auditDirectoryFailureFS struct {
	*rt.MemoryFS
	failure   error
	kind      string
	failPath  string
	openCount int
	swaps     int
}

func (f *auditDirectoryFailureFS) Open(name string) (rt.ReadFileHandle, error) {
	if f.kind == "open" && name == f.failPath {
		return nil, f.failure
	}
	file, err := f.MemoryFS.Open(name)
	if err != nil {
		return nil, err
	}
	f.openCount++
	return &auditDirectoryHandle{ReadFileHandle: file, filesystem: f, name: name}, nil
}

func (f *auditDirectoryFailureFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if f.kind == "read" && name == f.failPath {
		return nil, f.failure
	}
	children, err := f.Glob(path.Join(name, "*"))
	if err != nil {
		return nil, err
	}
	entries := make([]fs.DirEntry, 0, len(children))
	for _, child := range children {
		info, err := f.Stat(child)
		if err != nil {
			return nil, err
		}
		entries = append(entries, fs.FileInfoToDirEntry(info))
	}
	return entries, nil
}

func (f *auditDirectoryFailureFS) SyncDir(name string) error {
	if f.kind == "directory sync" && name == f.failPath {
		return f.failure
	}
	return f.MemoryFS.SyncDir(name)
}

func (f *auditDirectoryFailureFS) Replace(from, to string) error {
	if from == "assets" || to == "assets" {
		f.swaps++
	}
	return f.MemoryFS.Replace(from, to)
}

type auditDirectoryHandle struct {
	rt.ReadFileHandle
	filesystem *auditDirectoryFailureFS
	name       string
}

func (f *auditDirectoryHandle) Sync() error {
	if f.filesystem.kind == "file sync" && f.name == f.filesystem.failPath {
		return f.filesystem.failure
	}
	return f.ReadFileHandle.Sync()
}

func (f *auditDirectoryHandle) Close() error {
	f.filesystem.openCount--
	return f.ReadFileHandle.Close()
}

func TestAuditDirectoryPreparationFailureKeepsOldTarget(t *testing.T) {
	for _, staged := range []bool{false, true} {
		for _, tc := range []struct{ kind, suffix string }{
			{kind: "read", suffix: ""},
			{kind: "read", suffix: "/sub"},
			{kind: "open", suffix: "/sub/entry"},
			{kind: "file sync", suffix: "/sub/entry"},
			{kind: "directory sync", suffix: "/sub"},
			{kind: "directory sync", suffix: ""},
		} {
			t.Run(map[bool]string{false: "Replace", true: "Staged.Replace"}[staged]+"/"+tc.kind+tc.suffix, func(t *testing.T) {
				f := &auditDirectoryFailureFS{MemoryFS: new(rt.MemoryFS), failure: errors.New("directory preparation failed")}
				must(t, f.MkdirAll("assets", 0o755))
				must(t, f.WriteFile("assets/entry", []byte("old"), 0o644))
				j := Journal{FS: f, Path: "journal"}
				staging := "assets.next"
				var s *Staged
				if staged {
					var err error
					s, err = j.Stage(t.Context(), ReplaceOptions{}, "assets")
					must(t, err)
					defer func() { must(t, s.Abort(t.Context(), "test ended")) }()
					staging = s.Paths()[0]
				}
				must(t, f.MkdirAll(staging+"/sub", 0o755))
				must(t, f.WriteFile(staging+"/sub/entry", []byte("new"), 0o644))
				f.kind, f.failPath = tc.kind, staging+tc.suffix
				var err error
				if staged {
					err = s.Replace(t.Context())
				} else {
					err = j.Replace(t.Context(), []Replacement{{Target: "assets", Staged: staging}}, ReplaceOptions{})
				}
				if !errors.Is(err, f.failure) {
					t.Fatalf("Replace returned %v, want preparation error", err)
				}
				old, err := f.ReadFile("assets/entry")
				must(t, err)
				if string(old) != "old" || f.swaps != 0 {
					t.Errorf("target changed before preparation completed: %q; swaps=%d", old, f.swaps)
				}
				if f.openCount != 0 {
					t.Errorf("preparation leaked %d handles", f.openCount)
				}
				if _, err := f.Stat(staging + "/sub/entry"); err != nil {
					t.Errorf("staged tree was consumed on preparation failure: %v", err)
				}
			})
		}
	}
}

type auditNativeDirectoryFS struct {
	osFilesystem
	opened      []string
	directories []string
}

func (f *auditNativeDirectoryFS) openForSync(name string) (*os.File, error) {
	f.opened = append(f.opened, name)
	return os.OpenFile(name, os.O_RDWR, 0)
}

func (f *auditNativeDirectoryFS) ReadDir(name string) ([]fs.DirEntry, error) {
	f.directories = append(f.directories, name)
	return os.ReadDir(name)
}

func TestAuditDirectorySyncPreservesLinks(t *testing.T) {
	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" || runtime.GOOS == "plan9" {
		t.Skip("native filesystem locks are unavailable")
	}
	dir := t.TempDir()
	target, staged, outside := filepath.Join(dir, "assets"), filepath.Join(dir, "assets.next"), filepath.Join(dir, "outside")
	must(t, os.MkdirAll(target, 0o755))
	must(t, os.WriteFile(filepath.Join(target, "old"), []byte("old"), 0o644))
	must(t, os.MkdirAll(filepath.Join(staged, "sub"), 0o755))
	must(t, os.WriteFile(filepath.Join(staged, "sub", "entry"), []byte("new"), 0o644))
	must(t, os.MkdirAll(outside, 0o755))
	must(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("outside"), 0o644))
	links := map[string]string{
		"directory-link": outside,
		"file-link":      filepath.Join(outside, "secret"),
		"dangling-link":  filepath.Join(outside, "missing"),
	}
	for name, destination := range links {
		if err := os.Symlink(destination, filepath.Join(staged, name)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	f := new(auditNativeDirectoryFS)
	j := Journal{FS: f, Path: filepath.Join(dir, "journal")}
	must(t, j.Replace(t.Context(), []Replacement{{Target: target, Staged: staged}}, ReplaceOptions{}))
	if !slices.Equal(f.opened, []string{filepath.Join(staged, "sub", "entry")}) {
		t.Errorf("synced unexpected files: %q", f.opened)
	}
	if !slices.Equal(f.directories, []string{staged, filepath.Join(staged, "sub")}) {
		t.Errorf("traversed unexpected directories: %q", f.directories)
	}
	for name, want := range links {
		info, err := os.Lstat(filepath.Join(target, name))
		must(t, err)
		if info.Mode()&fs.ModeSymlink == 0 {
			t.Errorf("%s is no longer a symbolic link", name)
		}
		got, err := os.Readlink(filepath.Join(target, name))
		must(t, err)
		if got != want {
			t.Errorf("%s points to %q, want %q", name, got, want)
		}
	}
}

type auditRootedDirectoryFS struct {
	*rt.OSFS
	opened []string
}

func (f *auditRootedDirectoryFS) Open(name string) (rt.ReadFileHandle, error) {
	f.opened = append(f.opened, name)
	return f.OSFS.Open(name)
}

func TestAuditDirectoryHandleEntriesPreserveLinks(t *testing.T) {
	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" || runtime.GOOS == "plan9" {
		t.Skip("native filesystem locks are unavailable")
	}
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "assets"), 0o755))
	must(t, os.MkdirAll(filepath.Join(dir, "assets.next"), 0o755))
	const destination = "../missing-outside-tree"
	if err := os.Symlink(destination, filepath.Join(dir, "assets.next", "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	root, err := rt.OpenOSFS(dir)
	must(t, err)
	defer func() { must(t, root.Close()) }()
	f := &auditRootedDirectoryFS{OSFS: root}
	j := Journal{FS: f, Path: "journal"}
	must(t, j.Replace(t.Context(), []Replacement{{Target: "assets", Staged: "assets.next"}}, ReplaceOptions{}))
	if !slices.Equal(f.opened, []string{"assets.next"}) {
		t.Errorf("directory handle enumeration opened unexpected entries: %q", f.opened)
	}
	got, err := os.Readlink(filepath.Join(dir, "assets", "link"))
	must(t, err)
	// os.Symlink stores the target with the platform separator.
	if want := filepath.FromSlash(destination); got != want {
		t.Errorf("link points to %q, want %q", got, want)
	}
}

func TestAuditDirectoryGlobLiteralNames(t *testing.T) {
	f := new(rt.MemoryFS)
	const staged = "assets[?*].next"
	must(t, f.MkdirAll(staged+"/sub[?*]", 0o755))
	file, err := f.Create(staged+"/sub[?*]/entry", 0o644)
	must(t, err)
	_, err = io.WriteString(file, "new")
	must(t, err)
	must(t, file.Close())
	j := Journal{FS: f, Path: "journal"}
	must(t, j.Replace(t.Context(), []Replacement{{Target: "assets", Staged: staged}}, ReplaceOptions{}))
	f.Crash()
	data, err := f.ReadFile("assets/sub[?*]/entry")
	must(t, err)
	if string(data) != "new" {
		t.Errorf("literal directory names were not synced: %q", data)
	}
}
