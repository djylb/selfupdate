package selfupdate

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestDirSourceBeyondTwoGiB(t *testing.T) {
	const size = 1<<31 + 1<<20
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "app"))
	must(t, err)
	_, err = f.WriteAt([]byte("end"), size-3)
	must(t, err)
	must(t, f.Close())
	a := Artifact{Name: "app", URL: "app", Size: size}
	r, offset, err := (&DirSource{Dir: dir, MaxSize: size}).Open(t.Context(), a, size-3)
	must(t, err)
	got, err := io.ReadAll(r)
	must(t, err)
	must(t, r.Close())
	if offset != size-3 || string(got) != "end" {
		t.Fatalf("%q from %d", got, offset)
	}
}
