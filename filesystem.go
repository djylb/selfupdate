package selfupdate

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/djylb/lifecycle/rt"
)

func (j Journal) filesystem() rt.FS {
	if j.FS == nil {
		return osFilesystem{}
	}
	return j.FS
}

func (j Journal) osPaths() bool {
	_, ok := j.filesystem().(interface{ nativePaths() })
	return ok
}

func (j Journal) filePath(name string) (string, error) {
	if j.osPaths() {
		return filepath.Abs(name)
	}
	if !fs.ValidPath(name) || strings.ContainsAny(name, "\\:\x00") {
		return "", &fs.PathError{Op: "validate", Path: name, Err: fs.ErrInvalid}
	}
	return name, nil
}

func (j Journal) dir(name string) string {
	if j.osPaths() {
		return filepath.Dir(name)
	}
	return path.Dir(name)
}

func (j Journal) base(name string) string {
	if j.osPaths() {
		return filepath.Base(name)
	}
	return path.Base(name)
}

func (j Journal) join(dir, name string) string {
	if j.osPaths() {
		return filepath.Join(dir, name)
	}
	return path.Join(dir, name)
}

// osFilesystem accepts native paths, including absolute paths across volumes.
// The rooted backend owns the platform lock, atomic replacement and sync.
type osFilesystem struct{}

func (osFilesystem) nativePaths() {}

func (osFilesystem) Open(name string) (rt.ReadFileHandle, error) {
	return os.Open(name)
}

func (osFilesystem) Create(name string, perm fs.FileMode) (rt.WriteFileHandle, error) {
	return os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
}

func (osFilesystem) Stat(name string) (fs.FileInfo, error)  { return os.Stat(name) }
func (osFilesystem) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }
func (osFilesystem) Rename(from, to string) error           { return os.Rename(from, to) }
func (osFilesystem) Remove(name string) error               { return os.Remove(name) }
func (osFilesystem) RemoveAll(name string) error            { return os.RemoveAll(name) }
func (osFilesystem) ReadFile(name string) ([]byte, error)   { return os.ReadFile(name) }
func (osFilesystem) Glob(pattern string) ([]string, error)  { return filepath.Glob(pattern) }
func (osFilesystem) ReadDir(name string) ([]fs.DirEntry, error) {
	return os.ReadDir(name)
}
func (osFilesystem) Mkdir(name string, perm fs.FileMode) error {
	return os.Mkdir(name, perm)
}
func (osFilesystem) MkdirAll(name string, perm fs.FileMode) error {
	return os.MkdirAll(name, perm)
}
func (osFilesystem) Chmod(name string, perm fs.FileMode) error { return os.Chmod(name, perm) }
func (osFilesystem) CopyOwner(name string, info fs.FileInfo) error {
	return copyOwner(name, info)
}

func (osFilesystem) WriteFile(name string, data []byte, perm fs.FileMode) error {
	return withOSDir(filepath.Dir(name), func(f *rt.OSFS) error {
		return f.WriteFile(filepath.Base(name), data, perm)
	})
}

func (osFilesystem) Replace(from, to string) error {
	dir := filepath.Dir(to)
	if filepath.Dir(from) != dir {
		return &os.LinkError{Op: "replace", Old: from, New: to, Err: fs.ErrInvalid}
	}
	return withOSDir(dir, func(f *rt.OSFS) error {
		return f.Replace(filepath.Base(from), filepath.Base(to))
	})
}

func (osFilesystem) RenameNoReplace(from, to string) error {
	dir := filepath.Dir(to)
	if filepath.Dir(from) != dir {
		return &os.LinkError{Op: "renamenoreplace", Old: from, New: to, Err: fs.ErrInvalid}
	}
	return withOSDir(dir, func(f *rt.OSFS) error {
		return f.RenameNoReplace(filepath.Base(from), filepath.Base(to))
	})
}

func (osFilesystem) SyncDir(name string) error {
	return withOSDir(name, func(f *rt.OSFS) error { return f.SyncDir(".") })
}

func (osFilesystem) Lock(name string) (io.Closer, error) {
	root, err := rt.OpenOSFS(filepath.Dir(name))
	if err != nil {
		return nil, err
	}
	defer closeQuietly(root)
	return root.Lock(filepath.Base(name))
}

func withOSDir(dir string, fn func(*rt.OSFS) error) error {
	root, err := rt.OpenOSFS(dir)
	if err != nil {
		return err
	}
	defer closeQuietly(root)
	return fn(root)
}

func (j Journal) lstat(name string) (fs.FileInfo, error) {
	if filesystem, ok := j.filesystem().(interface {
		Lstat(name string) (fs.FileInfo, error)
	}); ok {
		return filesystem.Lstat(name)
	}
	return j.filesystem().Stat(name)
}

func (j Journal) openForSync(name string) (rt.ReadFileHandle, error) {
	if native, ok := j.filesystem().(interface {
		openForSync(name string) (*os.File, error)
	}); ok {
		return native.openForSync(name)
	}
	return j.filesystem().Open(name)
}

// readDir prefers enumeration APIs that report read errors. Glob is only
// a fallback for custom filesystems with the complete-or-error contract
// documented on Journal.FS; filepath.Glob and fs.Glob suppress I/O errors.
func (j Journal) readDir(name string) ([]fs.DirEntry, error) {
	fsys := j.filesystem()
	if reader, ok := fsys.(interface {
		ReadDir(name string) ([]fs.DirEntry, error)
	}); ok {
		return reader.ReadDir(name)
	}
	dir, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	if reader, ok := dir.(interface {
		ReadDir(n int) ([]fs.DirEntry, error)
	}); ok {
		entries, readErr := reader.ReadDir(-1)
		return entries, errors.Join(readErr, dir.Close())
	}
	if err = dir.Close(); err != nil {
		return nil, err
	}
	pattern := strings.NewReplacer("[", "[[]", "*", "[*]", "?", "[?]").Replace(name)
	if j.osPaths() && filepath.Separator != '\\' {
		pattern = strings.ReplaceAll(pattern, `\`, `\\`)
	}
	children, err := fsys.Glob(j.join(pattern, "*"))
	if err != nil {
		return nil, err
	}
	entries := make([]fs.DirEntry, 0, len(children))
	for _, child := range children {
		if j.dir(child) != name {
			return nil, &fs.PathError{Op: "readdir", Path: child, Err: fs.ErrInvalid}
		}
		info, err := j.lstat(child)
		if err != nil {
			return nil, err
		}
		entries = append(entries, fs.FileInfoToDirEntry(info))
	}
	return entries, nil
}

// syncDirTree persists the regular files and directory entries of a staged
// tree before its backup can be discarded. Links and special entries are
// preserved by syncing their parent, never opened or followed. A custom
// filesystem supporting links must provide Lstat, as Journal.FS documents.
func (j Journal) syncDirTree(name string) error {
	fsys := j.filesystem()
	entries, err := j.readDir(name)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		base := entry.Name()
		if base == "." || base == ".." || j.base(base) != base {
			return &fs.PathError{Op: "readdir", Path: base, Err: fs.ErrInvalid}
		}
		child := j.join(name, base)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			if err := j.syncDirTree(child); err != nil {
				return err
			}
		case info.Mode().IsRegular():
			if err := j.syncFile(child); err != nil {
				return err
			}
		}
	}
	if err := fsys.SyncDir(name); err != nil {
		return err
	}
	step("synced directory " + j.base(name))
	return nil
}

func (j Journal) syncFile(name string) error {
	file, err := j.openForSync(name)
	if err != nil {
		return err
	}
	defer closeQuietly(file)
	if err := file.Sync(); err != nil {
		return err
	}
	step("synced " + j.base(name))
	return nil
}

func (j Journal) removeAll(name string) error {
	fsys := j.filesystem()
	if filesystem, ok := fsys.(interface{ RemoveAll(name string) error }); ok {
		return filesystem.RemoveAll(name)
	}
	err := fsys.Remove(name)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	info, statErr := j.lstat(name)
	if statErr != nil || !info.IsDir() {
		return err
	}
	pattern := strings.NewReplacer("[", "[[]", "*", "[*]", "?", "[?]").Replace(name)
	children, globErr := fsys.Glob(path.Join(pattern, "*"))
	if globErr != nil {
		return globErr
	}
	for _, child := range children {
		if path.Dir(child) != name {
			return fs.ErrInvalid
		}
		if childErr := j.removeAll(child); childErr != nil {
			return childErr
		}
	}
	return fsys.Remove(name)
}

func (j Journal) mkdir(name string) error {
	switch fsys := j.filesystem().(type) {
	case interface {
		Mkdir(name string, mode fs.FileMode) error
	}:
		return fsys.Mkdir(name, 0o755)
	default:
		if _, err := j.lstat(name); !errors.Is(err, fs.ErrNotExist) {
			if err == nil {
				return fs.ErrExist
			}
			return err
		}
		return j.mkdirAll(name)
	}
}

func (j Journal) mkdirAll(name string) error {
	filesystem, ok := j.filesystem().(interface {
		MkdirAll(name string, mode fs.FileMode) error
	})
	if !ok {
		return &fs.PathError{Op: "mkdir", Path: name, Err: errors.ErrUnsupported}
	}
	return filesystem.MkdirAll(name, 0o755)
}

func (j Journal) publish(name string, data []byte) error {
	f := journalFS{FS: j.filesystem(), j: j}
	if j.osPaths() {
		f.dir = j.dir(name)
		f.FS = publishDir{FS: f.FS, dir: f.dir}
		name = j.base(name)
	}
	return rt.Publish(f, name, bytes.NewReader(data), 0o600)
}

// publishDir adapts a native parent to the relative name contract of Publish.
type publishDir struct {
	rt.FS
	dir string
}

func (f publishDir) Create(name string, mode fs.FileMode) (rt.WriteFileHandle, error) {
	return f.FS.Create(filepath.Join(f.dir, name), mode)
}

func (f publishDir) Replace(from, to string) error {
	return f.FS.Replace(filepath.Join(f.dir, from), filepath.Join(f.dir, to))
}

func (f publishDir) RenameNoReplace(from, to string) error {
	return f.FS.RenameNoReplace(filepath.Join(f.dir, from), filepath.Join(f.dir, to))
}

func (f publishDir) Remove(name string) error {
	return f.FS.Remove(filepath.Join(f.dir, name))
}

func (f publishDir) SyncDir(name string) error {
	return f.FS.SyncDir(filepath.Join(f.dir, name))
}
