package selfupdate

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLegacyManifestInterop(t *testing.T) {
	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skip("cannot run the go command")
	}
	goCmd, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}

	key := newTestKey(t)
	file := artifactFor("app", "app.bin", FormatRaw, []byte("release data"))
	file.OS, file.Arch = "linux", "arm"
	variant := file
	variant.Variant, variant.URL = "v7", "app-v7.bin"
	image := file
	image.Kind, image.Image, image.URL, image.Format, image.SHA512 = KindImage, "images/app", "", FormatUnknown, ""
	m := manifestOf("app", Release{Version: "2.0.0", Artifacts: []Artifact{image, variant, file}})
	signed := mustSign(t, m, key)

	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module legacyclient\n\ngo 1.26\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "manifest.json"), signed, 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "public.key"), key.pub, 0o600))
	// The source fixture is from 165eed6. Only the format definitions
	// needed by the manifest reader are copied from the archive code.
	fixture := filepath.Join("testdata", "legacyclient")
	files, err := os.ReadDir(fixture)
	must(t, err)
	for _, file := range files {
		source, readErr := os.ReadFile(filepath.Join(fixture, file.Name()))
		must(t, readErr)
		must(t, os.WriteFile(filepath.Join(dir, strings.TrimSuffix(file.Name(), ".txt")), source, 0o600))
	}
	cmd := exec.CommandContext(t.Context(), goCmd, "test", "-v", "-timeout="+(30*time.Second).String(), ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("legacy client: %v\n%s", err, out)
	}
	t.Logf("legacy client:\n%s", out)
}
