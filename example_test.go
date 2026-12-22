package selfupdate_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/djylb/selfupdate"
)

// The release key's public half, compiled into the program.
const releaseKey = "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="

// Example shows the life cycle of a program that updates itself.
func Example() { //nolint:testableexamples // it needs a network and a restart, so it is compiled but never run
	ctx := context.Background()
	// First thing on every start: finish or undo an earlier update.
	j, err := selfupdate.ExecutableJournal()
	if err != nil {
		log.Fatal(err)
	}
	out, err := j.Startup(ctx, 1)
	if err != nil {
		log.Fatal(err)
	}
	pub, err := selfupdate.ParsePublicKey(releaseKey)
	if err != nil {
		log.Fatal(err)
	}
	u := &selfupdate.Updater{
		Sources: []selfupdate.Source{&selfupdate.HTTPSource{URL: "https://updates.example.com/app/manifest.json"}},
		Trust:   selfupdate.Trust{Keys: []selfupdate.TrustedKey{{Public: pub}}},
		Product: "app",
		Current: "1.4.2",
	}
	switch out.Status {
	case selfupdate.StatusPending:
		// Running the new version for the first time: check health, then
		// confirm. Exiting without Commit rolls back on the next start.
		if err = j.Commit(ctx); err != nil {
			log.Print(err)
		}
	case selfupdate.StatusRolledBack:
		// The old files are back: remember the failure, so the next checks
		// wait before trying again, and run the old code.
		if err = u.RecordOutcome(ctx, out); err != nil {
			log.Print(err)
		}
		restart()
	case selfupdate.StatusIdle, selfupdate.StatusInProgress, selfupdate.StatusCleanup:
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	plan, err := u.Update(ctx, selfupdate.Operation{})
	cancel()
	switch {
	case errors.Is(err, selfupdate.ErrPendingRestart):
		return
	case err != nil:
		log.Print(err)
		return
	case plan.Candidate == nil:
		return // up to date or held back: plan.Route says why
	}
	log.Printf("installed %s, restarting", plan.Candidate.Version)
	restart()
}

// restart runs the program again on the code now on disk.
func restart() {
	if err := selfupdate.Relaunch("", nil); err != nil {
		log.Fatal(err)
	}
	os.Exit(0) // Windows: the new process has started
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
		Sources:   []selfupdate.MirrorSource{{ID: "cache", Repository: "owner/files"}},
		Releases: []selfupdate.Release{{
			Version: "1.5.0", MinPeerVersion: "1.0.0",
			Channels: []string{"stable"}, Rollout: &selfupdate.Rollout{Percent: 25},
			Artifacts: []selfupdate.Artifact{{
				Name: "app", OS: "linux", Arch: "amd64", Kind: selfupdate.KindDEB,
				Mirror: map[string]selfupdate.MirrorRef{"cache": {Commit: strings.Repeat("a", 40)}},
				URL:    "app-1.5.0-linux-amd64.deb",
				Size:   int64(len(binary)),
				SHA256: fmt.Sprintf("%x", d.SHA256),
				Format: selfupdate.FormatRaw,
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
