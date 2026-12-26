# selfupdate

**Lets your Go program replace itself with a newer version, but only one that you signed, and brings the old version back if the new one does not work.**

Downloading a file and renaming it over the program takes ten lines. The rest is harder: a hijacked download server, a power cut in the middle, a new version that crashes at once on a machine that nobody can reach, a user who is three versions behind.

Use it when:

- a daemon or agent runs on many machines and should keep itself current;
- a command-line tool should have an `app update` command;
- a program needs fresh data files, such as a rule database, from the same kind of source;
- machines without internet get their updates from a mounted drive.

It is not for programs that come from an app store or from the package manager of the system: let those update them. It installs no services and has no server part; a directory on any web server is enough.

What sets it apart from fetching the latest release:

| Risk | What happens |
| --- | --- |
| The server or a mirror is hijacked | Only a manifest signed with your key counts. It pins size and digest of every file, and the file that was checked is the one that is unpacked. |
| Somebody serves an old, vulnerable release again | Manifests expire, the highest serial is remembered, and going back takes a grant. |
| The release key is stolen | A recovery key, kept offline, revokes it on every client that receives the signed statement. |
| Power fails during the update | A journal records each step first. The next start finishes or undoes it. |
| The new version crashes | It has to confirm itself. If it does not, a later start restores the old files. |
| An old version cannot jump to the newest | Rules in the manifest lead it through the versions in between. |
| A malicious archive | Paths are checked, links and devices refused, sizes and counts limited. |

```sh
go get github.com/djylb/selfupdate
```

Requires Go 1.26. Apart from the standard library it needs two small helper packages.

## In your program

```go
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
```

Call `started` before any real work, and `update` from a timer or a command. If one returns true, call `restart`.

`Check` only looks, and `Apply` installs what it found. Set `Files` to replace more than the executable, such as plugins or a whole directory.

## Publish a release

Create the key once and keep the file offline. The command prints the public half for your program:

```sh
go install github.com/djylb/selfupdate/cmd/selfupdate@latest
selfupdate keygen -out release.key
```

Start a `manifest.json` for the product:

```json
{"format": 1, "product": "app", "baseline": [], "releases": []}
```

Then for each release add the files, check, sign, and check the result once more:

```sh
selfupdate artifact -name app -os linux -arch amd64 -member app \
    -into manifest.json -version 1.5.0 dist/app_1.5.0_linux_amd64.tar.gz
selfupdate lint -in manifest.json
selfupdate sign -key release.key -expires 720h -in manifest.json -out dist/manifest.json
selfupdate verify -pub ed25519:... -in dist/manifest.json -dist dist
```

Upload the files first and `dist/manifest.json` last.

## Upgrade rules

Without rules every newer version can be installed from every older one. A rule closes a step. This one makes everything before 1.9.4 go there first:

```json
{"id": "stone", "effect": "block", "from": "<1.9.4", "to": ">=1.10.0-0"}
```

Others hold back a major version until the user agrees, retract a bad release, or roll out to a part of the machines. The [package documentation](https://pkg.go.dev/github.com/djylb/selfupdate) has examples.

## Packages

| You want | Package |
| --- | --- |
| to update a program or its data files | [`selfupdate`](https://pkg.go.dev/github.com/djylb/selfupdate) |
| to download files from a release site that publishes checksums, without a signature of your own | [`releasesrc`](https://pkg.go.dev/github.com/djylb/selfupdate/releasesrc) |
| to create keys and to describe, check and sign releases | [`cmd/selfupdate`](https://pkg.go.dev/github.com/djylb/selfupdate/cmd/selfupdate) |

## Good to know

- Sign the manifest again before it expires, even without a new release. Clients refuse an expired one.
- A program that cannot even reach `Startup` cannot undo its update. Let the service manager or a wrapper call `Startup` for it, see `Journal`.
- Under a service manager you can exit after `Apply` instead of calling `Relaunch`, if it starts the program again.
- For data files use a second `Updater` with its own product and journal, and `Install`, which needs no confirmation.
- Whoever can write to the directory of the program, or has the signing key, is not kept out.

See the [API reference](https://pkg.go.dev/github.com/djylb/selfupdate) for the rest.

## License

[Apache-2.0](LICENSE)
