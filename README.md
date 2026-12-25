# selfupdate

Package `selfupdate` lets a Go program update itself and the data files it
depends on: daemons, command-line tools, agents on servers, desktop programs
and small devices alike.

```
go get github.com/djylb/selfupdate
```

## What it does

- **Release sources.** A `Source` returns the signed manifest and opens the
  artifacts it lists. `HTTPSource` reads both over HTTP — a `manifest.json`
  in a static directory next to the artifacts it lists by relative URL is
  enough — and resumes downloads with range requests. `DirSource` reads
  them from a local directory, such as a mounted drive, for offline and
  air-gapped updates. Implement `Source` for anything else (an API, object
  storage, a peer). Resolvers query the sources concurrently and use the
  highest valid serial. Every download is verified against the winning manifest.
- **Signatures.** Manifests are signed with Ed25519. Clients trust a list of
  keys (identified by key IDs), may require several signatures, and may give
  a key an end of validity to retire it during rotation. Detached
  signatures over a single file are available too (`SignArtifact`,
  `VerifyArtifact`).
- **Versions.** Semantic versions with full pre-release ordering
  (`ParseVersion`, `CompareVersions`) and version sets (`ParseVersionSet`).
- **Upgrade paths.** Rules in the manifest say which versions can go where:
  stepping stones, manual-only boundaries, retractions, no-way-back lines,
  rollouts, channels, conditions on facts such as peer versions. `Resolve` is
  a pure function that finds the route. See [Upgrade paths](#upgrade-paths).
- **Downloads.** `Download` bounds the size, resumes interrupted downloads,
  hashes as it streams (only the digests the artifact lists, SHA-256 and
  SHA-512 supported), reports progress and returns the verified file open,
  so the content that is unpacked is the content that was checked.
  `DownloadTo` writes to any `Dest`, such as the in-memory `Buffer`.
- **Archives.** `Extract` takes named files out of raw, `.gz` (also
  multi-member), `.tar`, `.tar.gz` and `.zip` artifacts; `ExtractDir`
  unpacks a whole tree with path checks. Symlinks, hard links, devices,
  duplicates and size bombs are rejected. Both can be cancelled and report
  progress.
- **Replacement.** A `Journal` swaps a set of files and directories by
  rename in their own directories, keeps backups, and either commits or
  rolls back. On Unix an existing regular file stays at its path throughout
  installation and rollback. The journal records every path up front and
  recovery can be repeated after an interruption. See
  [Power loss and recovery](#power-loss-and-recovery). Operating system
  file locks serialize journal operations. The kernel releases the locks
  when a process dies.
- **Health-checked commit.** An update starts *pending*. The new version
  confirms itself with `Commit` once it is healthy; a start that does not
  is rolled back by the next one.
- **Restart.** `Relaunch` re-executes the program in place on Unix and
  starts a successor on Windows.
- **Policy.** `OnManifest` sees every verified manifest and `Authorize`
  every candidate (version, channels, signers, artifact); either can refuse.
  `LocalRules` add the program's own gates.

## Threat model

The update channel is assumed hostile: the server, the network, mirrors and
caches may serve anything. The configured public keys are the roots of trust.

| Threat | Defence |
| --- | --- |
| Modified or substituted artifact | The signed manifest pins the exact size and digest of every artifact; content is checked before it is unpacked, and unpacked from the same open file. |
| Forged manifest | Ed25519 signature over the exact payload bytes, with a context prefix; unsigned manifests are rejected unless `Trust.InsecureSkipSignature` is set. |
| Hash and package from the same place | Digests come only from the signed manifest, never from a file next to the artifact, unless the caller opts in to digest-only trust (`DownloadOptions.DigestOnly`, see [Release sites](#release-sites)). |
| Rollback to an old, vulnerable release | Going back needs a grant the client gives (`downgrade:any`, or `downgrade:offered` for one the manifest offers); `Update` never does it by itself. |
| Replay of an old signed manifest (freeze) | Every manifest expires. `State` remembers the highest serial and its payload hash in the current key generation. `MinSerial` sets a floor for the configured generation. |
| Ambiguous signed JSON | Duplicate keys, trailing data, repeated versions and repeated rule ids are rejected. Unknown fields are ignored by clients and refused by publishers, so a misspelt field is caught before signing. |
| Manifest of one product applied to another | The manifest names its product and the client checks it. |
| Compromised or retired key | Use an offline recovery key to revoke a release key. General signature policies also support `NotAfter` and `Threshold`. |
| Archive path traversal ("zip slip"), links | `Extract` takes output paths from the caller only; `ExtractDir` and `DirSource` check every name with `filepath.Localize` and refuse links and devices. |
| Decompression bombs | Per-file, total and entry-count limits. |
| Remote party forcing an update | `Authorize` hook, channels, rules that need grants. |
| Broken release | Pending state, health-checked commit, automatic rollback, and a growing wait before that edge is tried again (`RecordOutcome`). |
| Crash or power loss mid-update | The journal records each swap before it starts. A supervisor can run recovery if the program cannot start. See [Power loss and recovery](#power-loss-and-recovery). |
| Concurrent updaters | Operating system locks per journal and per shared download; concurrent journal operations wait their turn, a second update gets `ErrBusy`. |

Out of scope: an attacker who can write to the program's directory or holds
the signing key; protecting the clock (a wrong clock weakens expiry checks).

## Publishing

Create a key once and keep the private half offline:

```
go run github.com/djylb/selfupdate/cmd/selfupdate keygen -out release.key
```

It prints the public key (`ed25519:...`) to compile into the program;
`selfupdate pubkey -key release.key` prints it again. For each release,
add each artifact to the manifest and sign it:

```
selfupdate artifact -name app -os linux -arch amd64 -member app \
    -into manifest.json -version 1.5.0 dist/app_1.5.0_linux_amd64.tar.gz
selfupdate lint -in manifest.json -previous last.json
selfupdate sign -key release.key -expires 720h -in manifest.json -out dist/manifest.json
selfupdate verify -pub ed25519:... -in dist/manifest.json -dist dist
```

The format follows from the file name (`-format raw` is needed for plain
files), `-member` checks that the archive holds the program, and the URL
defaults to the file name, relative to the manifest. `verify -dist dir`
checks the size and digests of every artifact with a relative URL against
its file below `dir`; artifacts with absolute `http`/`https` URLs and all
mirrors are downloaded and checked the same way with `-fetch`. An artifact the given
flags do not cover makes `verify` fail and lists it, so a pass means every
artifact was checked. `manifest.json` is the
JSON form of `Manifest`, and `sign` refuses unknown fields and lint errors:

```jsonc
{
  "format": 1,
  "product": "app",
  "baseline": [],
  "releases": [
    {"version": "1.5.0", "artifacts": [ /* added by "selfupdate artifact" */ ]},
    {"version": "1.6.0-rc.1", "channels": ["beta"], "artifacts": [ ]}
  ]
}
```

`sign` sets the publication time to now, the expiry to now plus `-expires` and
the serial to one above its input; re-sign before the manifest expires, even
without a new release
(`verify -out manifest.json` writes the verified manifest, ready to be signed again).
See [Key recovery](#key-recovery) for revocation. `SignManifest` signs from Go without the checks of `lint`, so run `Manifest.Lint` first; `sign-file` and
`verify-file` handle detached signatures. Keep one manifest for the product at
a fixed address, listing every maintenance line, and do not put a pre-release
outside a channel: everyone would see it. Serials grow within each key generation. To go back
to an older manifest run `selfupdate revert -from old.json -in manifest.json`
and sign the result.

## Resolve releases

Configure a `Resolver` with your signed index sources, product name
and signature policy. Call `Exact` with a version and a `Platform` for a new
installation, or `Upgrade` with the current version and policy in a `Query`.
Set `Platform.Variant` for variant-specific artifacts, and select an image
with `KindImage`. Use the returned digest reference with your registry
client, or call `Resolution.Download` for file and archive artifacts.
Use `format` to describe files (`raw`, `gz`) and archives (`tar`, `tar.gz`,
`zip`). Omit `kind` for these artifacts. For a container image, set
`"kind": 2` (`KindImage`) and omit `format`.
In manifest JSON, write variant-specific architectures as `"arch": "arm/v7"`.
List a separate `"arch": "arm"` artifact when publishing for clients that
request the base architecture.

Upload every referenced artifact before publishing the signed index. Call
`VerifyPublished` with a source that can open the uploaded artifacts, then
sign and publish the index. For image artifacts, the source opens the
registry manifest by its repository and digest.

### Sources and freshness

Give `ResolverConfig.State` a separate `FileState` path per product to keep
replay protection and revocations across restarts. The default state lives
only as long as the resolver. `Updater` uses persistent state by default.
Keep that file protected and back it up. A missing file starts from the
compiled trust policy and `MinSerial`. A damaged file stops the check with
`ErrCorruptState`. Restore a known good backup whenever possible. Only
after explicit confirmation, call `ResetCorruptState(ctx, state)` or
`u.ResetCorruptState(ctx)`. The file store rechecks the file under its
lock and refuses to reset a healthy or missing file. Resetting discards
the saved key rotation, highest serial, rollout identity, failures and
pending handoffs. The next check starts from the build's trust policy
and `MinSerial`. This can make a revoked key or old manifest acceptable
again. Use a current build and reapply any missing rotation before checking.

**Privacy.** Each check contacts every configured source concurrently by
default. Each operator can observe the request, even when a local source
has the update. Set `SequentialSources: true` on `ResolverConfig` or
`Updater` to try sources in order and stop at the first verified, current
manifest. This can miss a newer serial on a later source. A download may
still contact other sources and mirrors if the first transfer fails.
Configure only the sources you are willing to contact.

In concurrent mode the first verified, current manifest starts a grace
period. `SourceGrace` on either configuration defaults to two seconds
when zero. Positive values set the duration and negative values wait for
all sources. At the deadline the resolver cancels remaining requests and
joins the workers. Set an overall context deadline for the wait before
the first answer. Custom implementations must honor cancellation and
bound blocking I/O. To use an existing session, return the signed
envelope from `Source.Fetch` and serve bytes from `Source.Open`, reporting
the actual starting offset.

Invalid signatures, expired manifests and other products cannot win.
The highest eligible serial received wins. Identical ties use configuration
order. Different payloads at that serial fail with `ErrStaleManifest`.
A repeated serial must also match the saved hash. The resolver records
the serial and hash even if the manifest contains no suitable release.
If it requires a capability the client lacks, the check returns
`ErrClientTooOld` (also matching `ErrUnsupportedManifest`). Tell the user
a newer client is needed. The unsupported manifest never reaches
`OnManifest` or release selection, and the saved serial prevents a
fallback to older content. For usable manifests `OnManifest` runs once
for the winner. If the updater cannot save the serial, it reports a
warning and withholds the candidate.

The winning source gets the first download attempt, followed by the
remaining sources in configuration order and then signed mirrors.
A partial download can continue on another source. A wrong digest
discards the bytes. Reuse the same caller-chosen destination for retries.
A resolution checks freshness again before and after download.

### Packages and mirrors

Set `Platform.Kind` explicitly for packages. The empty kind matches only
files and archives. `Updater` handles replacement files and archives.
For packages use `Resolver.Upgrade` or `Resolver.Exact` and keep the
returned file open through the platform checks.

```go
r, err := selfupdate.NewResolver(selfupdate.ResolverConfig{
    Product: "app", Sources: sources, Trust: trust,
    State: selfupdate.FileState(statePath),
    MirrorClient: client,
})
if err != nil { return err }
res, err := r.Upgrade(ctx, selfupdate.Query{
    Current: version, Grants: []string{"channel:stable"}, InstallID: installID,
}, selfupdate.Platform{OS: "android", Arch: "arm64", Kind: selfupdate.KindAPK})
if err != nil { return err }
if min := res.Release.MinPeerVersion; min != "" {
    order, err := selfupdate.CompareVersions(peerVersion, min)
    if err != nil { return err }
    if order < 0 { return errors.New("peer upgrade required") }
}
pkg, err := res.DownloadPackage(ctx, destination, selfupdate.DownloadOptions{})
if err != nil { return err }
defer pkg.File.Close()
return checkPlatformIdentity(pkg.File, pkg.Attrs)
```

An artifact can list `mirrors`, further absolute URLs of the same file in
order of preference. They are part of the signed manifest, so clients build
no addresses themselves and a new manifest changes them for everyone. The
manifest may come from any source. The configured sources open the
artifact's own `url` first, then `MirrorClient` fetches the mirrors. Leave
it nil to use the configured sources alone.

Some hosts limit the size of one file. Cut a larger file into consecutive
pieces of equal length, publish them at the mirror's URL followed by `.001`,
`.002` and so on (`Mirror.Files` lists the URLs), and add the length as
`part_size`: `{"url": "https://cdn.example.com/files/app.apk", "part_size": 16000000}`.
Without `part_size` the URL is the whole file. `size` and the digests are always
those of the whole file, which is what the client checks and stores. A
transfer that breaks off resumes inside the piece it had reached, on the
mirror or on another source. `Resolution.URLs` leaves a split mirror out,
since no single URL returns the file.

Format 1 accepts these additional fields. This excerpt shows the
publisher input for a package. Supply the actual file size and both
SHA-256 values before signing.

```jsonc
{
  "releases": [{
    "version": "2.0.0", "min_peer_version": "1.5.0",
    "channels": ["stable"], "rollout": {"percent": 25, "paused": false},
    "artifacts": [{
      "name": "app", "os": "android", "arch": "arm64",
      "package": "apk", "format": "raw", "url": "app.apk",
      "size": 1234, "sha256": "<file digest>",
      "attrs": {"application_id": "test.app", "version_code": 7,
                "certificate_sha256": "<certificate digest>",
                "min_sdk": 21, "abi": "arm64-v8a"},
      "mirrors": [{"url": "https://cdn.example.com/files/app.apk"}]
    }]
  }]
}
```

- A release has one artifact per name, OS, architecture, variant and kind.
  Use `artifact -package apk -format raw -attrs '<JSON object>'` or write
  the fields directly. `package` accepts lowercase names such as `msi`,
  `pkg`, `deb`, `rpm` and `apk`. Packages use `raw` or `gz` and require a
  positive size and SHA-256. For `gz` the outer pins cover the compressed file.
  To receive the original package, also set
  `"unpacked": {"size": 4321, "sha256": "<original file digest>"}`.
  `DownloadPackage` first verifies the compressed bytes, then streams gzip
  output to a new caller-chosen file and checks the exact length and SHA-256.
  Use an unused destination path. Failed extraction removes its output.
  `DownloadOptions.MaxUnpackedSize` defaults to 1 GiB, negative values are
  invalid, and the signed output size is always enforced. Set `CompressedPath`
  to a separate scratch file to resume across calls. Otherwise the compressed
  cache is temporary. Without `unpacked`, the method returns the original
  download unchanged. `Resolution.Download` always returns the transfer bytes.
- For APK supply the application ID, positive version code and certificate
  SHA-256. An MSI or PKG may name its signer: `signer_subject` together with
  `certificate_sha256`, or `team_id`. Without one the size and digest in the
  signed manifest decide alone. If `PackageAttrs.NamesSigner` reports one, the
  caller must verify it and never fall back to the digest. Digests use
  lowercase hex. The caller checks the actual platform signature, installed identity and version policy
  before installation. `DownloadPackage` returns the signed expectations
  and verifies the file bytes. It never runs an installer.
- `min_peer_version` is a semantic version for caller policy. Channels
  and rollout apply to `Upgrade`. `Exact` is a direct lookup. Use `requires`
  for capabilities a client must understand.
- `mirrors` holds absolute http or https URLs without credentials or
  fragment. `part_size` is optional, positive and below `size`.
- Publication with `DecodeManifest` and the signing command rejects unknown
  fields, including nested attributes. `OpenManifest` verifies the exact
  payload bytes before ignoring unknown fields. Duplicate keys are errors.
  New readers infer ordinary kinds in older documents. Publishers keep the
  numeric `kind` encoding for images and add `selfupdate:package` to each
  package's `requires` so older readers skip it safely. Preserve the
  original signed envelope when relaying a manifest.

## Key recovery

Configure one ordinary key and a separate offline Ed25519 key.

```go
trust := selfupdate.Trust{
    Keys: []selfupdate.TrustedKey{{Public: releasePublic}},
    RecoveryKey: recoveryPublic,
}
```

Either key can sign a manifest. Only the offline key can authorize a
replacement. To recover, generate a fresh release key and sign a separate
statement offline with `SignRotation(KeyRotation{Product: product,
Generation: nextGeneration, ReleaseKey: FormatPublicKey(newPublic),
Expires: deadline}, recoveryPrivate)`. Deliver the resulting bytes to
`Resolver.Rotate` or `Updater.Rotate` before resolving the next release.
Configure a persistent `ResolverConfig.State` before calling `Rotate`.
A resolver with implicit memory-only state refuses rotation. The statement
has its own signature context. It names the product, recovery key ID, new
release key, expiry and a strictly higher generation.

For the command-line tool, prepare `rotation.json` with `product`,
`generation` and `release_key` (the new public key in `ed25519:...` form).
Run the following command offline.

```
selfupdate rotate -key recovery.key -in rotation.json -out rotation.signed.json -expires 24h
```

The tool derives `recovery_id` and sets `expires`. Its default lifetime
is 24 hours. Keep the window short because a still-valid older statement
can be replayed to clients that have yet to rotate. Issue a fresh statement
for clients that missed the window. `DecodeRotation` and the publisher
reject unknown fields. Clients ignore unknown signed fields after
verification. Duplicate keys and malformed statements are rejected with
`ErrMalformedManifest`.

Acceptance atomically stores the new authority and resets the serial
sequence. Publish with that `generation` and a positive serial. Even a
compromised signer that exhausted the original serial range cannot block
this step. The old key immediately loses authority in that state. Old
manifests, including those signed by the offline key, carry the previous
generation and are rejected. Statement expiry never restores a revoked
key. Clients that have yet to receive the statement still trust the old
key. A compromised signer can publish malicious software during this window.

Start at generation zero (omitted). Ship the new public key and
`Trust.Generation` in subsequent builds. **A build that changes the offline
recovery key must set `Trust.Generation` above every rotation generation
ever issued.** A stored rotation takes precedence only when strictly newer
than the build. The next accepted manifest clears superseded, inconsistent
records. The state tracks the serial and payload hash by generation, so a
higher build generation can start again at serial one.

On `ErrNewerGeneration`, fetch the rotation statement, call `Rotate` and
retry the check. If only the unknown new key signed the manifest, signature
verification can return `ErrUnsigned` before the generation can be read.
Distribute the rotation separately so clients can obtain it in that case.
Use `verify -generation N` for that generation. For manual verification load `State` and call
`StateData.EffectiveTrust` before `OpenManifest`. The latter alone has no
persistent memory. Protect the state and the recovery key independently.

## Upgrade paths

Versions form an implicit graph: every forward edge is open, every other edge
closed, and rules change that. A rule has a `from` and `to` version set,
conditions, and one of three effects:

| Effect | Meaning |
| --- | --- |
| `block` | The edge is closed unless the caller holds a grant from `unlock`. With no `unlock` nothing lifts it. |
| `allow` | Cancels `baseline` gates on the edge and offers a downgrade. It never cancels a block in `rules`. |
| `notice` | Information only; it never affects routing. |

`baseline` is mandatory and states the default gates, so a forgotten rule fails
safe. `rules` holds the exceptions; their order has no meaning.

```jsonc
{
  "baseline": [
    {"id": "major", "effect": "block", "unlock": ["accept:major"], "url": "https://example.com/major",
     "when": [{"fact": "edge.crosses", "in": ["major"]}]}
  ],
  "rules": [
    // A stepping stone: first go to 1.9.4.
    {"id": "stone", "effect": "block", "from": "<1.9.4", "to": ">=1.10.0-0", "url": "https://example.com/1.9"},
    // No way back past a migration.
    {"id": "no-back", "effect": "block", "from": ">=2.0.0-0", "to": "<2.0.0-0"},
    // A retracted release, and a hint for those who have it.
    {"id": "bad", "effect": "block", "to": "=1.5.2", "unlock": ["force"]},
    {"id": "bad-note", "effect": "notice", "class": "retracted", "from": "=1.5.2"}
  ]
}
```

Boundaries use `-0`, the lowest pre-release of a version: `<2.0.0` still holds
`2.0.0-rc.1`. `lint` reports boundaries that miss a listed pre-release.

**Grants** are open strings the program gives per run: nothing for a background
check, `user` and `rollout` when somebody asks for an update, more for a force
option. `force`, `rollout`, `reinstall`, `downgrade:any`, `downgrade:offered`,
`retry-failed` and `channel:<name>` mean something to the package; rules may name
anything else, such as `accept:<rule-id>`. `Route.Offers` says what a grant
would open, for a dialog.

**Facts** feed conditions. `os`, `arch`, `name`, `to.label` and `edge.crosses`
are built in; others are declared in `facts`, passed in `Updater.Facts`, and
every condition on them says what a missing value means. Only facts declared
`stable` count on later edges of a route.

**The route.** `Route.Next` is the step to take. Later steps cannot be judged for
certain, since what a future version will know is not known yet, so `Goal` is
the highest version reachable for certain and `Horizon` the highest reachable if
everything uncertain opens up. Routing is optimistic: it heads for `Horizon`,
preferring certain ways when several reach as high. A real fork can still
pick the higher way and stop in front of a gate that never opens, below what the
certain way would have reached; compare `Goal` with `Horizon`, or close the fork
with a rule.

**Capabilities** keep old clients safe from new things. Each layer has
`requires`: the manifest (unusable as a whole), a release (does not exist for
that source), an artifact (the next one is taken) and a rule (`if_unknown` decides).
A format, digest or action of an artifact counts as `format:<x>`, `digest:<x>`,
`action:<kind>`. A release's `provides` is its complete set, exported from the
build (`LibraryCapabilities` plus its own), which lets a route use a version as
a bridge to one the running version cannot install. Clients ignore unknown
fields, and damage stays in its entry.

**When a new version refuses.** Only the new version knows what it can take over
from. Compile the bound in and check it in `Verify`, by running the staged
program, and on the first start:

```go
var minUpgradeFrom = selfupdate.MustVersionSet(">=1.9.4")
err := selfupdate.CheckUpgradeFrom(from, minUpgradeFrom)
```

A refusal (`ErrUpgradeFromRejected`, or `RejectUpgrade` on a first start) is
remembered for that source and artifact and does not expire; `Update` goes on
with the next way at once.

| Failure | Remembered | Wait |
| --- | --- | --- |
| New version refused the source | Yes | None: taken out until the artifact changes |
| Rolled back, unconfirmed (`RecordOutcome`), or undone by `Journal.Rollback` (noticed by the next `Check`) | Yes | 1 hour, times 4 per repeat, at most 7 days (`FailureBackoff`) |
| Handoff not confirmed in time | Yes | The same |
| Rollback of an interrupted swap, reported to `RecordOutcome` | No | |
| Download, permissions, other `Verify` or action errors | No | |

The grant `retry-failed` lifts the first three. A new artifact digest voids
the record. A new version must not write destructively while pending, since it
may still be rolled back; after `Commit` there is no automatic way back.

**Other ways to install.** `Updater.FilesFor` picks the files per candidate, from
its attrs, with paths that stay in compiled code. `Updater.Actions` runs code of
the program for artifacts with an `action`; it may return `ActionHandedOff` when
an installer takes over, which holds further updates until `ConfirmHandoff` or
`HandoffTimeout`. The handoff is recorded before the action starts and cleared
when it returns an error or `ActionDone`, so an installer that ends the program
is not started twice. After `ActionDone` the update counts as awaiting a restart
(`ErrPendingRestart`) until the new version runs; if the old version still runs
after `HandoffTimeout`, it counts as a failure. While a handoff or a finished
action is open, no swap starts either (`ErrBusy`). One action runs at a time per
journal, under a file lock; it must not apply another candidate. There is no journal behind an action:
atomicity and rollback are up to it.

**State.** `Updater.State` keeps the serial, a rollout identifier that is never
reported, and the failure records, by default in a file next to the journal. It
holds no rules, so a new manifest always corrects a bad one.

## Using it

Call `Startup` on the updater's journal first on every start, before real
work:

```go
j, err := selfupdate.ExecutableJournal() // or u.Journal if you set it
if err != nil { ... }
out, err := j.Startup(ctx, 1)
if err != nil { ... }
switch out.Status {
case selfupdate.StatusPending:
	// First start of a new version: check health, then confirm.
	if selfCheck() == nil {
		err = j.Commit(ctx)
	}
case selfupdate.StatusRolledBack:
	// The previous files are back: remember the failure and run the old
	// code.
	_ = u.RecordOutcome(ctx, out)
	return selfupdate.Relaunch("", nil)
}
```

`Startup(ctx, n)` allows `n` starts without a commit; the next one rolls
back. Only real starts should count: runs that do not exercise the program,
such as `--version` or `--help`, should call `Recover` instead, which
finishes interrupted work but leaves a pending update's count alone. With
no journal, both only remove lock files a crashed process left behind.
Committing after the process has run for a
while, or after it has served its first request, is common. The context
bounds only the wait for another process's journal operation.

Check for and apply updates:

```go
u := &selfupdate.Updater{
	Sources: []selfupdate.Source{
		&selfupdate.HTTPSource{URL: "https://updates.example.com/app/manifest.json"},
		&selfupdate.HTTPSource{URL: "https://mirror.example.com/app/manifest.json"},
	},
	Trust:   selfupdate.Trust{Keys: []selfupdate.TrustedKey{{Public: releaseKey}}},
	Product: "app",
	Current: version,
}
plan, err := u.Check(ctx)       // or u.Update(ctx, op) to check and apply
switch {
case errors.Is(err, selfupdate.ErrPendingRestart):
	return nil
case err != nil:
	return err
case plan.Candidate == nil:
	return nil // up to date or held back: plan.Route says which, and why
}
op := selfupdate.Operation{ID: requestID} // "" = not recorded
if err := u.Apply(ctx, plan.Candidate, op); err != nil { return err }
// restart into plan.Candidate.Version
```

By default `Apply` replaces the executable with the archive member named
like it (`app`, or `app.exe` on Windows). Set `Files` to install several
files, or whole directories (`Dir`), from one artifact as one set, such as
a program and its plugins or web assets; one member may go to several
targets. The journal stays next to the executable whatever `Files` lists.
`Verify` sees the unpacked files before anything is replaced, for example
to run the new executable once, and can stop the update. The grant `reinstall`
accepts the running version again, to repair an installation. `DryRun`
stops after verification and staging. `DownloadDir` keeps partial downloads so they resume. While an
update is pending or in progress, or a finished one left files that cannot
be deleted yet (`Peek` reports `StatusCleanup`), `Apply` fails at once with
`ErrBusy` instead of downloading again, and checking for the pending version itself gives
`ErrPendingRestart`. Installed files keep the permission bits of the files
they replace; new files get `Mode` (default 0o644, 0o755 for the default
executable); setuid, setgid and sticky bits are never carried over.

Data files, such as rule databases, use a second `Updater` with their own
product, version, `Files` and journal, and `Install`, which has no pending
step:

```go
rules := &selfupdate.Updater{
	Sources: []selfupdate.Source{src}, Trust: trust,
	Product: "rules", Current: currentRulesVersion,
	Files:   []selfupdate.File{{Target: "/var/lib/app/rules.db"}},
	Journal: selfupdate.JournalFor("/var/lib/app/rules.db"),
}
```

The building blocks — `OpenManifest`, `Download`, `Artifact.Check`,
`Extract`, `ExtractDir`, `Journal.Stage` and `Journal.Replace` — can be
used directly for other flows. `Stage` records the staging paths before the
new files are written, so a crash while writing them leaves nothing behind;
defer `Staged.Abort`, which does nothing after a successful `Replace`.
`Journal.Peek` reports the state without changing anything, for status
displays.

An update given an `Operation` ID can be followed across restarts:
`Journal.Operation(id)` reports it as accepted (recorded, files being
prepared; `Apply` records it before downloading), installing, pending
(with the starts so far), committed, rolled back (with the cause) or failed
(with the step that failed). The journal keeps the current update and the
last finished one, so whoever asked for an update can learn its result
after the program restarted, even if the reply to the request was lost.

## Release sites

The `releasesrc` package reads release metadata, per-file checksums and
artifacts. `Release` selects the latest release by default. Set
`Endpoints.Tag` for a fixed release and use `{tag}` in custom mirror
templates to pin them to the same release. `Direct` uses URL templates
for the file and checksum.

A `releasesrc.Source` serves signed manifests and artifacts. For an absolute
artifact URL, `Open` tries that URL first, then the configured mirrors in
order using the URL's last path segment as the file name. Use `Config.OnArtifactURL` to change
individual artifact candidates, such as pinning one mirror to a tag.
The hook receives the candidate's mirror template and the release tag
when known. It leaves manifest, metadata and checksum locations intact.

`Source.Pull` uses the SHA-256 digest published in the release metadata
or in a checksum file. Downloads resume into any `Dest` with a size
bound, and a file whose digest is already held is reported as `Unchanged`.

```go
src, err := releasesrc.Release("owner/data", releasesrc.Endpoints{Tag: "v1.2.3"}, releasesrc.Config{Client: client})
...
var buf selfupdate.Buffer
r := src.Pull(ctx, []releasesrc.Asset{{Name: "rules.db", Dest: &buf, HaveDigest: held}})[0]
```

`Config.Client` downloads artifacts. Metadata, signed manifests and
checksums always use verified HTTPS, with system certificate roots by
default. Set `Config.TrustClient` to configure roots, timeouts or redirects
independently. It accepts the standard HTTP transport with certificate
verification enabled for the requested host. Redirects must use HTTPS.

Without `TrustClient`, the trust client derives from `Config.Client`, so an
outbound policy on `Client` (custom dialer, proxy, timeouts, roots) also
binds checksum and metadata requests. The `*http.Transport` is cloned and
`Client.Timeout` carries over; certificate verification is always on, even
if `Client` sets `InsecureSkipVerify`. Cookies and `Client`'s redirect policy
do not carry over. A `Client` transport that is not a `*http.Transport`, or
that sets `DialTLS`, `DialTLSContext`, `TLSNextProto`, cleartext HTTP/2 or a
`ServerName` override, cannot be derived: construction fails with a
`FieldError` for `TrustClient`, and you must supply one. A `Client` without a
transport uses the system roots and a default dialer.
When using the browser's HTTP backend, the browser supplies the trust
store and redirects for trust requests are rejected.

Digest-only trust is weaker than a signed manifest: whoever can change the
release site or a mirror can change both a file and its digest, and nothing
stops an older release from being served again. Use it for data that a
publisher does not sign.

## Restarting and service managers

`Relaunch("", nil)` restarts the running executable with its arguments: it
replaces the process image on Unix (same PID, so a service manager sees
nothing). On Windows it starts the new process and returns; exit with
status zero right after.

Under a service manager it is usually simpler to exit after `Apply` and let
the manager start the new version: configure it to restart the service on
exit (for example "restart always" policies, or recovery actions on
Windows). `selfupdate` does not install or control services. If the new
version cannot even reach `Startup`, nothing rolls it back automatically;
a supervisor or a pre-start hook can call `JournalFor(exe).Startup` on the
program's behalf, or `Rollback` to undo a pending update. A journal damaged
from outside is reported as `ErrCorruptJournal` and never guessed at:
restore from the `*.selfupdate-old` backups by hand and delete it.

## Power loss and recovery

On Unix the journal syncs the staged file after setting its permissions
and owner, then syncs its directory. It saves the old program under
`*.selfupdate-old` with a hard link, or a synced copy if linking is
unavailable. It syncs the directory before renaming the staged file over
the program and again afterwards. Rollback follows the same sequence,
saving the new program at the journal's trash path before renaming the
backup over it. Allow space for a copy if the filesystem lacks hard links.
An existing backup without a journal stops the update with `fs.ErrExist`.
Check the backup before moving it out of the way.

The table describes one existing regular file. The journal covers the
whole set, so several files can show different versions until recovery.
A new path first appears on installation and disappears on rollback.
Replacing a directory requires two renames even on Unix. For continuous
access to the program, replace its file directly and keep its parent
directory in place.

| Interruption | Unix target | Windows target | Result of calling `Startup` |
| --- | --- | --- | --- |
| Before the swap starts | Old | Old | Keep old and discard recorded staging. |
| Saving old, before installing new | Old, even during a partial copy | Absent after the first rename. Backup holds old and staged holds new. | Restore or keep old. |
| New installed, journal still applying | New | New | Restore old from backup. |
| Pending confirmation | New | New | Count a start or roll back to old if the allowance is spent. |
| Saving new for rollback, before restoring old | New | Absent after the first rename. Trash holds new and backup holds old. | Restore old from backup. |
| Old restored, journal still restoring | Old | Old | Finish rollback. |
| Cleaning up | Committed new or restored old | Committed new or restored old | Keep the result and remove leftovers. |

These states assume the filesystem honors atomic renames and persistence
ordering. A rename interrupted before directory sync can leave either
adjacent state. Windows provides no directory sync through this API.
If the path is absent, run `JournalFor(exe).Startup` from a supervisor or
pre-start hook with the original target path before launching the program.

## Windows notes

- A running executable cannot be overwritten or deleted, but it can be
  renamed. The journal issues the two renames back to back. If the second
  fails, it tries to put the first file back before waiting to retry. If
  that also fails, the journal still records the missing path as described
  above. Commit deletes the old file. If the old process still holds the
  file open, the journal keeps its path for cleanup on a later start.
- Other files cannot be renamed while a process has them open: close data
  files, and every file in a directory being replaced, before installing.
- Renames are retried while a scanner or indexer holds a file open, for
  `Journal.RenameRetry` (10 seconds by default).
- After `Relaunch` the old and new processes overlap for a moment; the new
  one should retry ports and other exclusive resources.
- File ownership is not copied; new files inherit the directory's ACL.

## Platform support

Use `JournalFor(target)` with native OS paths. To install into a custom
filesystem, set `Journal.FS` and use slash-separated names relative to
that filesystem's root for the journal and every target. `Stage` returns
names in the same filesystem. An updater using a custom filesystem
requires explicit targets and puts its default state next to the journal.
A shared download directory is an OS path.

A custom filesystem can provide `Link(from, to string) error` to create
hard links. Otherwise the journal uses synced copies. Regular file
replacement needs atomic `Replace` and staged handles that support `Sync`.
Directory extraction needs a filesystem with `MkdirAll`. To replace an
entry whose permissions differ from those of the staged entry, supply a
filesystem with `Chmod` or stage the new entry with matching permissions.
Replacing a directory also syncs its regular files and directory entries
before installation, so the staged tree must be readable. Links and other
special entries are preserved without opening or following them. A custom
filesystem that supports symbolic links must expose `Lstat(name string)
(fs.FileInfo, error)`; without it, `Stat` must describe entries themselves.
Enumeration uses a filesystem's `ReadDir(name string) ([]fs.DirEntry,
error)` or its opened directory's `ReadDir(int) ([]fs.DirEntry, error)`
when available. A custom `Glob` fallback must return every matching entry
or an error. The standard `fs.Glob` suppresses I/O errors, so a custom
filesystem backed by fallible storage should expose one of the `ReadDir`
interfaces instead. Enumeration and sync errors stop the replacement
before any installed target is moved.
On systems whose OS file locking reports `errors.ErrUnsupported`, supply
a filesystem with an exclusive lock implementation.

`Relaunch` returns `errors.ErrUnsupported` on js/wasm, wasip1 and plan9.

## License

Apache License 2.0.
