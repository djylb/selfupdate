//go:build unix

package selfupdate

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"testing"
)

type noLinkFS struct{ osFilesystem }

func (noLinkFS) Link(_, _ string) error { return syscall.EPERM }

// Run the actual target before recovery, including after creating a copy
// that does not yet contain any data.
func TestExecutableContinuity(t *testing.T) {
	if runtime.GOOS == "android" || runtime.GOOS == "ios" {
		t.Skip("requires a shell and executable temporary files")
	}
	for _, mode := range []string{"link", "copy"} {
		for _, op := range []string{"replace", "rollback"} {
			t.Run(mode+"/"+op, func(t *testing.T) {
				for n := 1; ; n++ {
					dir := t.TempDir()
					app := filepath.Join(dir, "app")
					must(t, os.WriteFile(app, []byte("#!/bin/sh\necho old\n"), 0o751))
					original, err := os.Stat(app)
					must(t, err)
					j := JournalFor(app)
					if mode == "copy" {
						j.FS = noLinkFS{}
					}
					set := []Replacement{stage(t, app, "#!/bin/sh\necho new\n")}
					apply := func() error { return j.Replace(t.Context(), set, ReplaceOptions{Pending: true}) }
					run := apply
					if op == "rollback" {
						must(t, apply())
						backup, statErr := os.Stat(app + backupSuffix)
						must(t, statErr)
						if os.SameFile(original, backup) != (mode == "link") || backup.Mode() != original.Mode() {
							t.Fatalf("wrong backup: %v", backup)
						}
						run = func() error { return j.Rollback(t.Context()) }
					}
					stopped := crashAtStep(t, n, run)
					got, err := exec.CommandContext(t.Context(), app).Output()
					if err != nil || string(got) != "old\n" && string(got) != "new\n" {
						t.Fatalf("after step %d (%s): %q, %v", n, stopped, got, err)
					}
					out, err := j.Startup(t.Context(), 1)
					must(t, err)
					if out.Status == StatusPending {
						must(t, j.Rollback(t.Context()))
					}
					if got := readFile(t, app); got != "#!/bin/sh\necho old\n" {
						t.Fatalf("after step %d (%s) and recovery: %q", n, stopped, got)
					}
					if stopped == "" {
						break
					}
				}
			})
		}
	}
}

func TestReadOnlyProgramDirectory(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	must(t, os.WriteFile(app, []byte("old"), 0o755))
	set := []Replacement{stage(t, app, "new")}
	// Keep the journal writable to exercise the actual backup failure.
	j := Journal{Path: filepath.Join(t.TempDir(), "journal")}
	must(t, os.Chmod(dir, 0o555))
	t.Cleanup(func() { must(t, os.Chmod(dir, 0o755)) })
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, nil, 0o600); err == nil {
		t.Skip("process can write to read-only directories")
	}
	if err := j.Replace(t.Context(), set, ReplaceOptions{}); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("read-only replacement: %v", err)
	}
	if readFile(t, app) != "old" {
		t.Fatal("target changed")
	}
	must(t, os.Chmod(dir, 0o755))
	_, err := j.Startup(t.Context(), 1)
	must(t, err)
	if got := listDir(t, dir); !slices.Equal(got, []string{"app"}) {
		t.Fatalf("leftovers: %v", got)
	}
}

func TestSwapRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	link := filepath.Join(dir, "link")
	must(t, os.WriteFile(app, []byte("old"), 0o755))
	must(t, os.Symlink(app, link))
	j := JournalFor(app)
	for _, r := range []Replacement{stage(t, link, "new"), {Target: app, Staged: link}} {
		if err := j.Replace(t.Context(), []Replacement{r}, ReplaceOptions{}); err == nil {
			t.Fatalf("accepted symlink in %+v", r)
		}
		if dest, err := os.Readlink(link); err != nil || dest != app || readFile(t, app) != "old" {
			t.Fatalf("link or target changed: %q %v", dest, err)
		}
	}
}
