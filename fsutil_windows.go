//go:build windows

package selfupdate

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// Flushing a Windows file requires a writable handle.
func (osFilesystem) openForSync(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_WRONLY, 0)
}

const (
	errSharingViolation syscall.Errno = 32
	errLockViolation    syscall.Errno = 33
)

// transientRenameErrors are the rename failures caused by another
// process, such as a virus scanner, holding the file open for a moment.
var transientRenameErrors = []error{syscall.ERROR_ACCESS_DENIED, errSharingViolation, errLockViolation}

// copyOwner is a no-op: a new file inherits the ACL of its directory.
func copyOwner(string, fs.FileInfo) error { return nil }

// movePair issues the two renames back to back on systems that cannot
// replace a running executable. Put the target back before any retry wait.
func (osFilesystem) movePair(j Journal, target, aside, incoming string) error {
	f := journalFS{FS: j.filesystem(), j: j}
	err := j.retryRename(func() (error, bool) {
		if err := f.replaceOnce(target, aside); err != nil {
			return err, true
		}
		step("moved aside")
		if err := f.replaceOnce(incoming, target); err != nil {
			undoErr := f.replaceOnce(aside, target)
			return errors.Join(err, undoErr), undoErr == nil
		}
		return nil, false
	})
	if err != nil {
		return err
	}
	step("renamed " + j.base(incoming))
	return f.SyncDir(j.dir(target))
}
