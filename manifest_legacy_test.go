package selfupdate

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module legacyclient\n\ngo 1.26\n"), 0o600))
	keyFile := filepath.Join(dir, "private.key")
	must(t, os.WriteFile(keyFile, []byte(FormatPrivateKey(key.priv)), 0o600))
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
	run := func(dir string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, goCmd, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOWORK=off")
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Fatalf("go %v: %v\n%s", args, runErr, out)
		}
		t.Logf("go %v\n%s", args, out)
	}
	run(dir, "test", "-v", "-run=^TestSignHistory$", ".")
	oldFile := filepath.Join(dir, "history.json")
	var old envelope
	must(t, json.Unmarshal([]byte(readFile(t, oldFile)), &old))
	if strings.Contains(string(old.Payload), `"kind"`) {
		t.Fatal("legacy signer emitted kind")
	}
	want, err := DecodeManifest(old.Payload)
	must(t, err)
	if len(want.Releases) != 4 {
		t.Fatalf("legacy signer emitted %d releases", len(want.Releases))
	}

	merged := filepath.Join(dir, "merged.json")
	run(".", "run", "./cmd/selfupdate", "verify", "-pub", FormatPublicKey(key.pub), "-in", oldFile, "-out", merged)
	m, err := DecodeManifest([]byte(readFile(t, merged)))
	must(t, err)
	if !reflect.DeepEqual(m.Releases, want.Releases) {
		t.Fatalf("verify -out changed history: got %+v, want %+v", m.Releases, want.Releases)
	}
	file := artifactFor("app", "app.bin", FormatRaw, []byte("release data"))
	file.OS, file.Arch = "linux", "arm"
	variant := file
	variant.Variant, variant.URL = "v7", "app-v7.bin"
	image := file
	image.Kind, image.Image, image.URL, image.Format, image.SHA512 = KindImage, "images/app", "", FormatUnknown, ""
	packages := packageManifest()
	m.Sources = packages.Sources
	extra := packages.Releases[0].Artifacts[:2:2]
	extra[0].OS, extra[0].Arch = "linux", "arm" // same platform as file: legacy readers must pass it over
	m.Releases = append(m.Releases, Release{Version: "0.35.7", MinPeerVersion: "0.35.0", Artifacts: append(extra, image, variant, file)})
	payload, err := json.Marshal(m)
	must(t, err)
	must(t, os.WriteFile(merged, payload, 0o600))
	signed := filepath.Join(dir, "manifest.json")
	run(".", "run", "./cmd/selfupdate", "sign", "-key", keyFile, "-in", merged, "-out", signed)

	var env envelope
	must(t, json.Unmarshal([]byte(readFile(t, signed)), &env))
	mergedManifest, err := DecodeManifest(env.Payload)
	must(t, err)
	opened, err := OpenManifest([]byte(readFile(t, signed)), key.trust(), mergedManifest.Published)
	must(t, err)
	if got := opened.Manifest.Releases; len(got) != 5 || !reflect.DeepEqual(got[:4], want.Releases) {
		t.Fatalf("re-sign changed history: got %+v, want %+v", got, want.Releases)
	}
	run(dir, "test", "-v", "-run=^TestReadManifest$", ".")
}
