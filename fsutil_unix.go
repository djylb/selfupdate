//go:build unix

package selfupdate

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

func (osFilesystem) Link(from, to string) error { return os.Link(from, to) }

// transientRenameErrors is empty: renames here fail for good or not at all.
var transientRenameErrors []error

// copyOwner gives p the owner and group of fi where the process may set
// them; an unprivileged process keeps its own.
func copyOwner(p string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	err := os.Lchown(p, int(st.Uid), int(st.Gid))
	if errors.Is(err, fs.ErrPermission) {
		return nil
	}
	return err
}
