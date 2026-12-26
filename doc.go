// Package selfupdate lets a program update itself and the files it depends
// on, safely and from any release source.
//
// The pieces fit together as a pipeline, and each can be used alone:
//
//   - a [Source] provides a signed [Manifest] and the artifacts it lists;
//     [HTTPSource] reads them over HTTP, [DirSource] from a local
//     directory, and publishers produce manifests with [SignManifest];
//   - [OpenManifest] verifies Ed25519 signatures against a [Trust] policy
//     with key IDs, several keys, thresholds and key expiry, and rejects
//     expired manifests;
//   - [Version] and [CompareVersions] order semantic versions, and
//     [VersionSet] names groups of them;
//   - [Resolve] finds the way from the running version through the rules of a
//     manifest, as a pure function, with [Manifest.Lint] and
//     [Manifest.Simulate] for reviewing them before signing;
//   - [Download] fetches an artifact from a Source with resumption, a size
//     bound and progress, and returns it verified against the manifest;
//     [DownloadTo] writes to any [Dest], and [DownloadOptions.DigestOnly]
//     accepts digests published without a signed manifest, a weaker trust;
//   - the releasesrc subpackage reads release sites, their checksum files
//     and mirrors;
//   - [Extract] and [ExtractDir] unpack raw, gzip, tar, tar.gz and zip
//     files without letting entry names choose output paths;
//   - a [Journal] swaps a set of files and directories by rename, keeps
//     backups, and commits or rolls back, also after a crash;
//   - [Relaunch] restarts the program on the new code.
//
// [Updater] composes them. A program that updates itself calls
// [Journal.Startup] early on every real start ([Journal.Recover] for runs
// such as printing its version):
//
//	j, err := selfupdate.ExecutableJournal()
//	...
//	out, err := j.Startup(ctx, 1)
//	switch out.Status {
//	case selfupdate.StatusPending:
//		// run a self-check, then j.Commit(ctx)
//	case selfupdate.StatusRolledBack:
//		// u.RecordOutcome(ctx, out); selfupdate.Relaunch("", nil)
//	case selfupdate.StatusIdle, selfupdate.StatusInProgress, selfupdate.StatusCleanup:
//	}
//
// On Unix each existing regular file remains available at its path
// throughout replacement and rollback. On Windows a power loss between
// two renames can leave the program path vacant. A supervisor can call
// [Journal.Startup] with the original [JournalFor] path before launch.
// Directory replacements also require two renames on Unix.
//
// Everything fails closed: unsigned or tampered manifests, artifacts
// without digests, older releases and expired manifests are rejected
// unless the caller opts in explicitly.
//
// # Trust
//
// The server, the network and the mirrors may serve anything. What counts
// are the public keys compiled into the program: they sign the manifest, and
// the manifest pins size and digest of every artifact, which is unpacked
// from the same open file that was checked. A replayed older manifest is
// recognized by its expiry and by the serial kept in [State]. Not covered
// are an attacker who can write to the directory of the program or holds the
// signing key, and a wrong clock, which weakens the expiry.
//
// # Publishing
//
// The selfupdate command creates keys and describes, checks and signs
// releases; [SignManifest] does it from Go, without the checks of
// [Manifest.Lint]. Upload the artifacts before the manifest. Keep one
// manifest per product at a fixed address, with all maintenance lines, and
// sign it again before it expires, also without a new release. A pre-release
// without a channel is visible to everyone.
//
// # Upgrade rules
//
// Every step to a newer version is open and every other step closed until a
// [Rule] changes it:
//
//	"baseline": [
//	  {"id": "major", "effect": "block", "unlock": ["accept:major"],
//	   "when": [{"fact": "edge.crosses", "in": ["major"]}]}
//	],
//	"rules": [
//	  {"id": "stone", "effect": "block", "from": "<1.9.4", "to": ">=1.10.0-0"},
//	  {"id": "no-back", "effect": "block", "from": ">=2.0.0-0", "to": "<2.0.0-0"},
//	  {"id": "bad", "effect": "block", "to": "=1.5.2", "unlock": ["force"]}
//	]
//
// The first asks before a new major version, the second sends old versions
// to 1.9.4 first, the third forbids the way back over a migration and the
// last retracts a release. The background check of a program holds no
// grants; add "user" and [GrantRollout] when somebody asks for an update.
//
// A new version should not write in a way that the old one cannot read
// before [Journal.Commit], since it may still be rolled back.
package selfupdate
