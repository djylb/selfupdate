// Command selfupdate creates keys, describes artifacts and signs and
// checks manifests for the selfupdate package.
//
// Usage:
//
//	selfupdate keygen -out release.key
//	selfupdate pubkey -key release.key
//	selfupdate artifact -name app -os linux -arch amd64 [-format tar.gz] [-url URL] [-member app]
//	        [-into manifest.json -version 1.5.0 [-channel beta] [-notes text] [-provides cap]...] dist/app_linux_amd64.tar.gz
//	selfupdate sign -key release.key [-expires 720h] [-serial n] [-in manifest.json] [-out manifest.signed.json]
//	selfupdate rotate -key recovery.key [-expires 24h] [-in rotation.json] [-out rotation.signed.json]
//	selfupdate lint [-in manifest.json] [-previous old.json] [-budget n]
//	selfupdate simulate [-in manifest.json] [-budget n]
//	selfupdate revert -from old.json -in manifest.json [-out manifest.json]
//	selfupdate verify -pub ed25519:... [-in manifest.signed.json] [-dist dir] [-fetch] [-out manifest.json]
//	selfupdate sign-file -key release.key [-out file.sig] file
//	selfupdate verify-file -pub ed25519:... -sig file.sig file
//
// The manifest given to sign is the JSON form of selfupdate.Manifest, read
// strictly: an unknown field is an error, and so is a finding of level error
// from lint. Signing always sets "published" to now, "expires" to now plus
// -expires and "serial" to one above its input (or -serial), so re-signing the
// output of verify renews it. lint reports mistakes in valid manifests and
// says how much it walked; simulate prints the route per source version, for
// review. revert prepares an older manifest for signing with a serial that
// still grows, since clients refuse lower ones. -format defaults to what the file name implies; a file name
// that implies none (a raw file) needs -format raw. -member checks that an
// archive holds the named files. -into adds the artifact to a release of a
// manifest file, creating the release if needed. Given -dist or -fetch,
// verify checks the size and digests of every artifact: relative URLs
// against the files below the -dist directory, absolute http and https
// URLs and mirrors by downloading them with -fetch. An artifact neither flag covers
// is an error, so a pass covers the whole manifest. verify -out writes the
// verified manifest to a file that sign accepts, to renew it. Every output file is
// replaced atomically.
//
// A release is published in four steps:
//
//	selfupdate artifact -name app -os linux -arch amd64 -member app -into manifest.json -version 1.5.0 dist/app_1.5.0_linux_amd64.tar.gz
//	selfupdate lint -in manifest.json -previous last.json
//	selfupdate sign -key release.key -expires 720h -in manifest.json -out dist/manifest.json
//	selfupdate verify -pub ed25519:... -in dist/manifest.json -dist dist
//
// manifest.json starts as {"format": 1, "product": "app", "baseline": [],
// "releases": []}. For rotate, rotation.json holds "product", "generation"
// and "release_key", the new public key; run it offline with the recovery
// key. After a rotation add -generation to verify.
// For a package, artifact takes its type with -package and its identity as
// a JSON object with -attrs, see selfupdate.PackageAttrs.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/djylb/lifecycle/rt"
	"github.com/djylb/selfupdate"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "selfupdate:", err) // exiting with status 1 anyway
		os.Exit(1)
	}
}

const usage = "usage: selfupdate keygen|pubkey|artifact|sign|rotate|lint|simulate|revert|verify|sign-file|verify-file [flags]"

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	cmds := map[string]func([]string, io.Reader, io.Writer) error{
		"keygen":      keygen,
		"pubkey":      pubkey,
		"artifact":    artifact,
		"sign":        signCmd,
		"rotate":      rotateCmd,
		"lint":        lint,
		"simulate":    simulate,
		"revert":      revert,
		"verify":      verify,
		"sign-file":   signFile,
		"verify-file": verifyFile,
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		return errors.New(usage)
	}
	return cmd(args[1:], stdin, stdout)
}

func keygen(args []string, _ io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := flags.String("out", "", "file to write the private key to (required, must not exist)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen: -out is required")
	}
	pub, priv, err := selfupdate.GenerateKey()
	if err != nil {
		return err
	}
	if err := writeNew(*out, []byte(selfupdate.FormatPrivateKey(priv)+"\n"), 0o600); err != nil {
		return err
	}
	return printPublic(stdout, pub)
}

func printPublic(w io.Writer, pub ed25519.PublicKey) error {
	_, err := fmt.Fprintf(w, "public key: %s\nkey id:     %s\n", selfupdate.FormatPublicKey(pub), selfupdate.KeyID(pub))
	return err
}

func pubkey(args []string, _ io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	key := flags.String("key", "", "private key file (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	priv, err := readPrivate(*key)
	if err != nil {
		return err
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	return printPublic(stdout, pub)
}

func artifact(args []string, _ io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("artifact", flag.ContinueOnError)
	var a selfupdate.Artifact
	var format selfupdate.Format
	var members stringList
	kind := flags.String("package", "", "package type, such as msi or apk")
	attrs := flags.String("attrs", "", "package identity as a JSON object")
	flags.StringVar(&a.Name, "name", "", "logical artifact name (required)")
	flags.StringVar(&a.OS, "os", "", "GOOS, empty for any")
	flags.StringVar(&a.Arch, "arch", "", "GOARCH, empty for any")
	flags.StringVar(&a.Variant, "variant", "", "exact architecture variant")
	flags.StringVar(&a.URL, "url", "", "artifact URL, may be relative to the manifest; default the file name")
	flags.TextVar(&format, "format", selfupdate.FormatUnknown, "raw, gz, tar, tar.gz or zip; default implied by the file name")
	flags.Var(&members, "member", "file the archive must hold (repeatable)")
	into := flags.String("into", "", "manifest JSON file to add the artifact to")
	version := flags.String("version", "", "release version, with -into")
	channel := flags.String("channel", "", "release channel of a new release, with -into")
	notes := flags.String("notes", "", "release notes of a new release, with -into")
	var provides stringList
	flags.Var(&provides, "provides", "capability of the release, with -into (repeatable); give the complete set the build exports")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 || a.Name == "" {
		return errors.New("artifact: expects -name and one file")
	}
	file := flags.Arg(0)
	implied := selfupdate.FormatOf(file)
	switch {
	case format == selfupdate.FormatUnknown && implied == selfupdate.FormatUnknown:
		return fmt.Errorf("artifact: the name %s implies no format: give -format (raw for a plain file)", file)
	case format == selfupdate.FormatUnknown:
		format = implied
	case implied != selfupdate.FormatUnknown && implied != format:
		return fmt.Errorf("artifact: -format %v, but the name %s implies %v", format, file, implied)
	}
	a.Format = format
	a.Kind = selfupdate.ArtifactKind(*kind)
	if *attrs != "" {
		identity, err := selfupdate.DecodePackageAttrs([]byte(*attrs))
		if err != nil {
			return err
		}
		a.Attrs = identity
	}
	if a.URL == "" {
		a.URL = filepath.Base(file)
	}
	size, d, err := selfupdate.DigestFile(file)
	if err != nil {
		return err
	}
	a.Size = size
	a.SHA256 = hex.EncodeToString(d.SHA256[:])
	a.SHA512 = hex.EncodeToString(d.SHA512[:])
	if err := a.Check(size, d); err != nil {
		return err
	}
	if err := checkMembers(file, a, members); err != nil {
		return err
	}
	if *into != "" {
		return addToManifest(*into, *version, *channel, *notes, provides, a)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(a)
}

// checkMembers extracts the named members into a temporary directory.
func checkMembers(file string, a selfupdate.Artifact, names []string) error {
	if len(names) == 0 {
		return nil
	}
	dir, err := os.MkdirTemp("", "selfupdate-members-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	members := make([]selfupdate.Member, len(names))
	for i, n := range names {
		members[i] = selfupdate.Member{Name: n, Path: filepath.Join(dir, strconv.Itoa(i))}
	}
	if err := selfupdate.Extract(context.Background(), f, a.Size, a.Format, members, selfupdate.ExtractOptions{}); err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	return nil
}

func addToManifest(path, version, channel, notes string, provides []string, a selfupdate.Artifact) error {
	if version == "" {
		return errors.New("artifact: -into needs -version")
	}
	if _, err := selfupdate.ParseVersion(version); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	m, err := selfupdate.DecodeManifest(data)
	if err != nil {
		return err
	}
	var r *selfupdate.Release
	for i := range m.Releases {
		if c, cerr := selfupdate.CompareVersions(m.Releases[i].Version, version); cerr == nil && c == 0 {
			r = &m.Releases[i]
		}
	}
	if r == nil {
		m.Releases = append(m.Releases, selfupdate.Release{Version: version, Notes: notes})
		r = &m.Releases[len(m.Releases)-1]
		if channel != "" {
			r.Channels = []string{channel}
		}
	} else if channel != "" && !slices.Contains(r.Channels, channel) {
		return fmt.Errorf("artifact: release %s is in channels %q", r.Version, r.Channels)
	}
	if len(provides) > 0 {
		r.Provides = provides
	}
	r.Artifacts = append(r.Artifacts, a)
	if err = r.CheckArtifacts(); err != nil {
		return err
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(out, '\n'), 0o644)
}

func readPrivate(file string) (ed25519.PrivateKey, error) {
	if file == "" {
		return nil, errors.New("-key is required")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	priv, err := selfupdate.ParsePrivateKey(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return priv, nil
}

func readPrivates(files []string) ([]ed25519.PrivateKey, error) {
	if len(files) == 0 {
		return nil, errors.New("at least one -key is required")
	}
	privs := make([]ed25519.PrivateKey, 0, len(files))
	for _, k := range files {
		priv, err := readPrivate(k)
		if err != nil {
			return nil, err
		}
		privs = append(privs, priv)
	}
	return privs, nil
}

func readTrust(pubs []string) (selfupdate.Trust, error) {
	var t selfupdate.Trust
	for _, p := range pubs {
		pub, err := selfupdate.ParsePublicKey(p)
		if err != nil {
			return t, err
		}
		t.Keys = append(t.Keys, selfupdate.TrustedKey{Public: pub})
	}
	return t, nil
}

func rotateCmd(args []string, stdin io.Reader, stdout io.Writer) error {
	return rotateAt(args, stdin, stdout, time.Now().UTC())
}

func rotateAt(args []string, stdin io.Reader, stdout io.Writer, now time.Time) error {
	flags := flag.NewFlagSet("rotate", flag.ContinueOnError)
	key := flags.String("key", "", "offline recovery private key file")
	expires := flags.Duration("expires", 24*time.Hour, "statement validity from now")
	in := flags.String("in", "-", "key rotation JSON")
	out := flags.String("out", "-", "signed rotation statement")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *expires <= 0 {
		return errors.New("rotate: expected flags only and a positive -expires")
	}
	data, err := readInput(*in, stdin)
	if err != nil {
		return err
	}
	k, err := selfupdate.DecodeRotation(data)
	if err != nil {
		return err
	}
	priv, err := readPrivate(*key)
	if err != nil {
		return err
	}
	k.Expires = now.Add(*expires)
	signed, err := selfupdate.SignRotation(k, priv)
	if err != nil {
		return err
	}
	return writeOutput(*out, stdout, append(signed, '\n'))
}

func signCmd(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("sign", flag.ContinueOnError)
	var keys stringList
	flags.Var(&keys, "key", "private key file (repeatable)")
	expires := flags.Duration("expires", 30*24*time.Hour, "validity from now")
	serial := flags.Uint64("serial", 0, "serial to use; default one above the input")
	in := flags.String("in", "-", "manifest JSON")
	out := flags.String("out", "-", "signed manifest")
	if err := flags.Parse(args); err != nil {
		return err
	}
	privs, err := readPrivates(keys)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	if *expires <= 0 {
		return errors.New("sign: -expires must be positive")
	}
	data, err := readInput(*in, stdin)
	if err != nil {
		return err
	}
	m, err := selfupdate.DecodeManifest(data)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	m.Published, m.Expires = now, now.Add(*expires)
	m.Serial++
	if *serial != 0 {
		m.Serial = *serial
	}
	report := m.Lint(selfupdate.LintOptions{})
	for _, f := range report.Findings {
		if f.Level == selfupdate.LintError {
			return fmt.Errorf("sign: %s: %s", f.Code, f.Message)
		}
	}
	signed, err := selfupdate.SignManifest(m, privs...)
	if err != nil {
		return err
	}
	return writeOutput(*out, stdout, append(signed, '\n'))
}

func readManifest(name string, stdin io.Reader) (*selfupdate.Manifest, error) {
	data, err := readInput(name, stdin)
	if err != nil {
		return nil, err
	}
	return selfupdate.DecodeManifest(data)
}

func lint(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("lint", flag.ContinueOnError)
	in := flags.String("in", "-", "manifest JSON")
	previous := flags.String("previous", "", "manifest JSON this one follows")
	budget := flags.Int("budget", 0, "combinations to walk; default one million")
	if err := flags.Parse(args); err != nil {
		return err
	}
	m, err := readManifest(*in, stdin)
	if err != nil {
		return err
	}
	o := selfupdate.LintOptions{Budget: *budget}
	if *previous != "" {
		if o.Previous, err = readManifest(*previous, nil); err != nil {
			return err
		}
	}
	report := m.Lint(o)
	for _, f := range report.Findings {
		if _, err := fmt.Fprintf(stdout, "%s %s: %s\n", f.Level, f.Code, f.Message); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(stdout, "walked %d combinations, exhausted %v, not enumerated: %s\n", report.Coverage.Combinations,
		report.Coverage.Exhausted, strings.Join(report.Coverage.Unverified, ", ")); err != nil {
		return err
	}
	if report.HasErrors() {
		return errors.New("lint: errors found")
	}
	return nil
}

func simulate(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("simulate", flag.ContinueOnError)
	in := flags.String("in", "-", "manifest JSON")
	budget := flags.Int("budget", 0, "combinations to walk; default one million")
	if err := flags.Parse(args); err != nil {
		return err
	}
	m, err := readManifest(*in, stdin)
	if err != nil {
		return err
	}
	rows, cov := m.Simulate(selfupdate.SimOptions{Budget: *budget})
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "FROM\tPLATFORM\tGRANTS\tFACTS\tNEXT\tGOAL\tHORIZON\tLATEST\tBLOCKED"); err != nil {
		return err
	}
	for _, r := range rows {
		var blocked []string
		for _, b := range r.Blocked {
			blocked = append(blocked, cmp.Or(b.RuleID, b.Code))
		}
		facts, err := json.Marshal(r.Facts)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "%s\t%s/%s/%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.From, r.OS, r.Arch, r.Name, strings.Join(r.Grants, ","), facts,
			cmp.Or(r.Next, "-"), r.Goal, r.Horizon, r.Latest, strings.Join(blocked, ",")); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if !cov.Exhausted {
		return fmt.Errorf("simulate: stopped after %d combinations", cov.Combinations)
	}
	return nil
}

func revert(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("revert", flag.ContinueOnError)
	from := flags.String("from", "", "older manifest JSON to go back to (required)")
	in := flags.String("in", "-", "current manifest JSON")
	out := flags.String("out", "-", "manifest JSON to sign")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *from == "" {
		return errors.New("revert: -from is required")
	}
	old, err := readManifest(*from, nil)
	if err != nil {
		return err
	}
	cur, err := readManifest(*in, stdin)
	if err != nil {
		return err
	}
	if old.Generation != cur.Generation {
		old.Generation, old.Serial = cur.Generation, cur.Serial
	} else {
		old.Serial = max(old.Serial, cur.Serial)
	}
	b, err := json.MarshalIndent(old, "", "  ")
	if err != nil {
		return err
	}
	return writeOutput(*out, stdout, append(b, '\n'))
}

func verify(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	var pubs stringList
	flags.Var(&pubs, "pub", "trusted public key (repeatable)")
	generation := flags.Uint64("generation", 0, "expected key generation")
	in := flags.String("in", "-", "signed manifest")
	dist := flags.String("dist", "", "directory to check the artifacts with relative URLs against")
	fetch := flags.Bool("fetch", false, "download and check the artifacts with absolute http(s) URLs and all mirrors")
	out := flags.String("out", "", "file to write the verified manifest to, ready to sign again; default standard output")
	if err := flags.Parse(args); err != nil {
		return err
	}
	t, err := readTrust(pubs)
	if err != nil {
		return err
	}
	data, err := readInput(*in, stdin)
	if err != nil {
		return err
	}
	t.Generation = *generation
	opened, err := selfupdate.OpenManifest(data, t, time.Now())
	if err != nil {
		return err
	}
	if *dist != "" || *fetch {
		if err := checkArtifacts(context.Background(), *dist, *fetch, opened.Manifest); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(stdout, "signed by: %s\n", strings.Join(opened.KeyIDs, ", ")); err != nil {
		return err
	}
	if *out != "" {
		b, err := json.MarshalIndent(opened.Manifest, "", "  ")
		if err != nil {
			return err
		}
		return writeAtomic(*out, append(b, '\n'), 0o644)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(opened.Manifest)
}

// checkArtifacts checks each file through the local or remote source.
func checkArtifacts(ctx context.Context, dir string, fetch bool, m *selfupdate.Manifest) error {
	var unchecked []string
	for i := range m.Releases {
		r := &m.Releases[i]
		for j := range r.Artifacts {
			a := &r.Artifacts[j]
			switch {
			case a.Kind == selfupdate.KindImage:
				unchecked = append(unchecked, r.Version+" "+a.Image+" (needs a registry source)")
			case absoluteURL(a.URL) && !fetch:
				unchecked = append(unchecked, r.Version+" "+a.URL+" (needs -fetch)")
			case !absoluteURL(a.URL) && dir == "":
				unchecked = append(unchecked, r.Version+" "+a.URL+" (needs -dist)")
			}
			if !fetch {
				for _, mirror := range a.Mirrors {
					unchecked = append(unchecked, r.Version+" "+mirror.URL+" (needs -fetch)")
				}
			}
		}
	}
	if len(unchecked) > 0 {
		return fmt.Errorf("verify: unchecked artifacts:\n  %s", strings.Join(unchecked, "\n  "))
	}
	if err := selfupdate.VerifyPublished(ctx, m, artifactSources{DirSource: &selfupdate.DirSource{Dir: dir}}); err != nil {
		return err
	}
	return selfupdate.VerifyMirrors(ctx, m, nil)
}

type artifactSources struct {
	*selfupdate.DirSource
	remote selfupdate.HTTPSource
}

func (s artifactSources) Open(ctx context.Context, a selfupdate.Artifact, offset int64) (io.ReadCloser, int64, error) {
	if absoluteURL(a.URL) {
		return s.remote.Open(ctx, a, offset)
	}
	return s.DirSource.Open(ctx, a, offset)
}

func absoluteURL(ref string) bool {
	u, err := url.Parse(ref)
	return err == nil && (u.Scheme != "" || u.Host != "")
}

func signFile(args []string, _ io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("sign-file", flag.ContinueOnError)
	var keys stringList
	flags.Var(&keys, "key", "private key file (repeatable)")
	out := flags.String("out", "-", "signature file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("sign-file: expects one file")
	}
	privs, err := readPrivates(keys)
	if err != nil {
		return fmt.Errorf("sign-file: %w", err)
	}
	f, err := os.Open(flags.Arg(0))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sigs, err := selfupdate.SignArtifact(f, privs...)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(sigs, "", "  ")
	if err != nil {
		return err
	}
	return writeOutput(*out, stdout, append(data, '\n'))
}

func verifyFile(args []string, _ io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("verify-file", flag.ContinueOnError)
	var pubs stringList
	flags.Var(&pubs, "pub", "trusted public key (repeatable)")
	sigFile := flags.String("sig", "", "signature file (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 || *sigFile == "" {
		return errors.New("verify-file: expects -sig and one file")
	}
	t, err := readTrust(pubs)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*sigFile)
	if err != nil {
		return err
	}
	var sigs []selfupdate.Signature
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&sigs); err != nil {
		return fmt.Errorf("%s: %w", *sigFile, err)
	}
	if _, err = dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: trailing data", *sigFile)
	}
	f, err := os.Open(flags.Arg(0))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	ids, err := selfupdate.VerifyArtifact(f, sigs, t, time.Now())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "signed by: %s\n", strings.Join(ids, ", "))
	return err
}

func readInput(name string, stdin io.Reader) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(name)
}

func writeOutput(name string, stdout io.Writer, data []byte) error {
	if name == "-" {
		_, err := stdout.Write(data)
		return err
	}
	return writeAtomic(name, data, 0o644)
}

// writeNew writes data to the file name, which must not exist, so that
// the name either holds all of data or does not exist.
func writeNew(name string, data []byte, mode os.FileMode) (err error) {
	tmp, err := tempFile(name, data, mode)
	if err != nil {
		return err
	}
	// A link fails if name exists, unlike a rename, and leaves tmp to
	// delete either way.
	if err = os.Link(tmp, name); err != nil && !errors.Is(err, fs.ErrExist) {
		err = fmt.Errorf("%s: the file system must support hard links, so the file appears complete or not at all: %w", name, err)
	}
	return errors.Join(err, os.Remove(tmp))
}

// writeAtomic replaces the file at name with data, so a reader never sees
// a partial file.
func writeAtomic(name string, data []byte, mode os.FileMode) error {
	root, err := rt.OpenOSFS(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return rt.Publish(outputFS{root}, filepath.Base(name), bytes.NewReader(data), mode)
}

type outputFS struct{ *rt.OSFS }

//nolint:ireturn // The filesystem interface requires this result type.
func (f outputFS) Create(name string, mode fs.FileMode) (rt.WriteFileHandle, error) {
	handle, err := f.OSFS.Create(name, mode)
	if err != nil {
		return nil, err
	}
	file, ok := handle.(*os.File)
	if !ok {
		return nil, errors.Join(fmt.Errorf("selfupdate: cannot set mode of temporary file %s", name), handle.Close(), f.Remove(name))
	}
	if err := file.Chmod(mode); err != nil {
		return nil, errors.Join(err, file.Close(), f.Remove(name))
	}
	return file, nil
}

func (f outputFS) SyncDir(name string) error {
	switch runtime.GOOS {
	case "js", "wasip1", "plan9":
		return nil
	default:
		return f.OSFS.SyncDir(name)
	}
}

// tempFile writes data, synced, to a new file next to name and returns
// its path.
func tempFile(name string, data []byte, mode os.FileMode) (_ string, err error) {
	f, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+".tmp-*")
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return "", errors.Join(err, os.Remove(f.Name()))
	}
	return f.Name(), nil
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
