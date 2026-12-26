//nolint:wrapcheck // Plain errors keep the examples short.
package selfupdate_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/djylb/selfupdate"
)

// The release key's public half, compiled into the program.
const releaseKey = "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="

func newUpdater() (*selfupdate.Updater, error) {
	pub, err := selfupdate.ParsePublicKey(releaseKey) // compiled into the program
	if err != nil {
		return nil, err
	}
	return &selfupdate.Updater{
		Sources: []selfupdate.Source{&selfupdate.HTTPSource{URL: "https://updates.example.com/app/manifest.json"}},
		Trust:   selfupdate.Trust{Keys: []selfupdate.TrustedKey{{Public: pub}}},
		Product: "app",
		Current: "1.4.2",
	}, nil
}

// started comes first on every start: it finishes or undoes an earlier update.
// It reports whether the program has to restart.
func started(ctx context.Context, u *selfupdate.Updater) (bool, error) {
	j, err := selfupdate.ExecutableJournal()
	if err != nil {
		return false, err
	}
	out, err := j.Startup(ctx, 1)
	if err != nil {
		return false, err
	}
	if out.Status == selfupdate.StatusPending {
		// The new version runs for the first time. Check its health here.
		// Without Commit, the next start brings the old version back.
		return false, j.Commit(ctx)
	}
	if out.Status == selfupdate.StatusRolledBack {
		// The old files are back, this process still runs the new code.
		return true, u.RecordOutcome(ctx, out)
	}
	return false, nil
}

// update installs the newest version that may be installed. It reports whether
// there was one, which runs after a restart.
func update(ctx context.Context, u *selfupdate.Updater) (bool, error) {
	plan, err := u.Update(ctx, selfupdate.Operation{})
	if err != nil || plan.Candidate == nil {
		return false, err // without a candidate plan.Route says why
	}
	return true, nil
}

func restart() error {
	err := selfupdate.Relaunch("", nil)
	if err == nil {
		os.Exit(0) // Windows only: the new process has started
	}
	return err
}

// Example shows the life cycle of a program that updates itself.
func Example() { //nolint:testableexamples // it needs a network and a restart, so it is compiled but never run
	ctx := context.Background()
	u, err := newUpdater()
	if err != nil {
		log.Panic(err)
	}
	again, err := started(ctx, u)
	if err != nil {
		log.Print(err)
	}
	if again {
		log.Panic(restart())
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	again, err = update(ctx, u)
	if err != nil && !errors.Is(err, selfupdate.ErrPendingRestart) {
		log.Print(err)
	}
	if again {
		log.Panic(restart())
	}
}

// ExampleSignManifest shows how a publisher produces a manifest.
func ExampleSignManifest() {
	_, priv, err := selfupdate.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	binary := []byte("the linux/amd64 package")
	d := selfupdate.DigestsOf(binary)
	m := &selfupdate.Manifest{
		Format:    selfupdate.ManifestFormat,
		Serial:    1,
		Baseline:  []selfupdate.Rule{},
		Product:   "app",
		Published: time.Unix(1, 0).UTC(),
		Expires:   time.Unix(1, 0).UTC().Add(30 * 24 * time.Hour),
		Releases: []selfupdate.Release{{
			Version: "1.5.0", MinPeerVersion: "1.0.0",
			Channels: []string{"stable"}, Rollout: &selfupdate.Rollout{Percent: 25},
			Artifacts: []selfupdate.Artifact{{
				Name: "app", OS: "linux", Arch: "amd64", Kind: selfupdate.KindDEB,
				Mirrors: []selfupdate.Mirror{{URL: "https://cdn.example.com/files/app-1.5.0-linux-amd64.deb"}},
				URL:     "app-1.5.0-linux-amd64.deb",
				Size:    int64(len(binary)),
				SHA256:  fmt.Sprintf("%x", d.SHA256),
				Format:  selfupdate.FormatRaw,
			}},
		}},
	}
	signed, err := selfupdate.SignManifest(m, priv)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(signed) > 0)
	// Output: true
}

// ExampleUpdater_Install updates a data file, such as a rule database,
// with no confirmation step, from a directory such as a mounted drive.
// The data file has its own journal, so it never waits for a pending
// update of the program.
func ExampleUpdater_Install() { //nolint:testableexamples // it writes under /var/lib, so it is compiled but never run
	pub, _ := selfupdate.ParsePublicKey(releaseKey)
	const db = "/var/lib/app/rules.db"
	u := &selfupdate.Updater{
		Sources: []selfupdate.Source{&selfupdate.DirSource{Dir: "/media/usb/rules"}},
		Trust:   selfupdate.Trust{Keys: []selfupdate.TrustedKey{{Public: pub}}},
		Product: "rules",
		Current: "2026.10.1",
		Files:   []selfupdate.File{{Target: db}},
		Journal: selfupdate.JournalFor(db),
	}
	ctx := context.Background()
	if _, err := u.Journal.Recover(ctx); err != nil {
		log.Print(err)
		return
	}
	plan, err := u.Check(ctx)
	if err != nil || plan.Candidate == nil {
		return
	}
	if err := u.Install(ctx, plan.Candidate, selfupdate.Operation{}); err != nil {
		log.Print(err)
	}
}

func ExampleCompareVersions() {
	c, _ := selfupdate.CompareVersions("1.0.0-rc.2", "1.0.0")
	fmt.Println(c)
	// Output: -1
}

// ExampleSignRotation prepares a statement for a separate recovery channel.
func ExampleSignRotation() {
	_, cold, err := selfupdate.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	next, _, err := selfupdate.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	statement, err := selfupdate.SignRotation(selfupdate.KeyRotation{
		Product: "app", Generation: 1, ReleaseKey: selfupdate.FormatPublicKey(next),
		Expires: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	}, cold)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(statement) > 0)
	// Output: true
}
