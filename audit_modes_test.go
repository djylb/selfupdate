package selfupdate

import (
	"io/fs"
	"testing"

	"github.com/djylb/lifecycle/rt"
)

func TestAuditSameMemberKeepsEachTargetMode(t *testing.T) {
	dir := t.TempDir()
	data := tarGz(t, false, tarEntry{name: "app", body: "new"})
	a := artifactFor("app", "bundle.tar", FormatTar, data)
	a.OS, a.Arch = "linux", "amd64"
	m := manifestOf("app", Release{Version: "2.0.0", Artifacts: []Artifact{a}})
	u := memUpdater(t, dir, m, "1.0.0")
	src, ok := u.Sources[0].(memSource)
	if !ok {
		t.Fatalf("source is %T", u.Sources[0])
	}
	src.data = map[string][]byte{"bundle.tar": data}
	u.Sources = []Source{src}
	f := new(rt.MemoryFS)
	u.Journal = Journal{FS: f, Path: "journal"}
	u.Files = []File{
		{Member: "app", Target: "program", Mode: 0o755},
		{Member: "app", Target: "private-copy", Mode: 0o600},
		{Member: "app", Target: "default-copy"},
	}
	must(t, u.Install(t.Context(), check(t, u), Operation{}))
	for name, want := range map[string]fs.FileMode{"program": 0o755, "private-copy": 0o600, "default-copy": 0o644} {
		info, err := f.Stat(name)
		must(t, err)
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o; want %04o", name, got, want)
		}
	}
}
