package selfupdate

import (
	"errors"
	"io"
	"io/fs"
)

// replaceExisting is shared by installation and rollback. The incoming
// file is already durable. Keep the target in place until the rename
// that installs its successor.
func (j Journal) replaceExisting(target, aside, incoming string) error {
	info, err := j.lstat(target)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return &fs.PathError{Op: "replace", Path: target, Err: fs.ErrInvalid}
	}
	if mover, ok := j.filesystem().(interface {
		movePair(j Journal, target, aside, incoming string) error
	}); ok {
		return mover.movePair(j, target, aside, incoming)
	}
	if info.IsDir() {
		// A rename cannot overwrite a nonempty directory.
		err = j.move(target, aside)
	} else {
		err = j.preserve(target, aside, info)
	}
	if err != nil {
		return err
	}
	return j.move(incoming, target)
}

// preserve makes a second name for target, or a synced copy on filesystems
// without hard links. Only the incoming rename consumes the staged name
// (or backup during rollback), so recovery can discard a partial copy.
func (j Journal) preserve(target, aside string, info fs.FileInfo) error {
	fsys := j.filesystem()
	linked := false
	if linker, ok := fsys.(interface{ Link(from, to string) error }); ok {
		err := linker.Link(target, aside)
		if errors.Is(err, fs.ErrExist) {
			return err
		}
		linked = err == nil
	}
	if linked {
		step("linked " + j.base(aside))
	} else if err := j.copyAside(target, aside, info); err != nil {
		return err
	}
	if err := fsys.SyncDir(j.dir(aside)); err != nil {
		return err
	}
	step("preserved " + j.base(aside))
	return nil
}

func (j Journal) copyAside(target, aside string, info fs.FileInfo) (err error) {
	fsys := j.filesystem()
	src, err := fsys.Open(target)
	if err != nil {
		return err
	}
	defer closeQuietly(src)
	dst, err := fsys.Create(aside, info.Mode().Perm())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	step("created " + j.base(aside))
	n, err := io.Copy(dst, src)
	if err != nil {
		return err
	}
	if n != info.Size() {
		return io.ErrUnexpectedEOF
	}
	current, err := j.lstat(aside)
	if err != nil {
		return err
	}
	if err := j.matchMetadata(aside, current, info); err != nil {
		return err
	}
	if err := dst.Sync(); err != nil {
		return err
	}
	step("copied " + j.base(aside))
	return nil
}
