package selfupdate

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ArtifactKind is an open package name. Only file and archive are selected
// implicitly. Ask for any other kind explicitly through Platform.Kind.
type ArtifactKind string

// Common artifact kinds.
const (
	KindArchive ArtifactKind = "archive"
	// KindImage is a container image. In the JSON of a manifest it is
	// written as "kind": 2, without a format; its artifact is resolved to a
	// digest reference.
	KindImage ArtifactKind = "image"
	KindFile  ArtifactKind = "file"
	KindMSI   ArtifactKind = "msi"
	KindPKG   ArtifactKind = "pkg"
	KindDEB   ArtifactKind = "deb"
	KindRPM   ArtifactKind = "rpm"
	KindAPK   ArtifactKind = "apk"
)

const packageCapability = "selfupdate:package"

func (k ArtifactKind) isPackage() bool {
	return k != "" && k != KindFile && k != KindImage && k != KindArchive
}

func validPackageName(k ArtifactKind) bool {
	return k == ArtifactKind(strings.ToLower(string(k))) && validIdents(string(k), false)
}

// PackageAttrs describes the expected platform identity. The caller must
// verify it using the platform's package and code signing APIs. An MSI or PKG
// without a signer rests on the size and digest in the signed manifest alone,
// see [PackageAttrs.NamesSigner].
//
// An APK needs ApplicationID, a positive VersionCode and CertificateSHA256.
// An MSI may name its signer with SignerSubject and CertificateSHA256, a PKG
// with TeamID. Digests are lowercase hex.
type PackageAttrs struct {
	ApplicationID     string `json:"application_id,omitempty"`
	CertificateSHA256 string `json:"certificate_sha256,omitempty"`
	ABI               string `json:"abi,omitempty"`
	SignerSubject     string `json:"signer_subject,omitempty"`
	TeamID            string `json:"team_id,omitempty"`
	VersionCode       int64  `json:"version_code,omitempty"`
	MinSDK            int    `json:"min_sdk,omitempty"`
}

// NamesSigner reports whether the manifest names a platform signer. Then the
// caller must verify it and never settle for the digest.
func (p PackageAttrs) NamesSigner() bool {
	return p.SignerSubject != "" || p.CertificateSHA256 != "" || p.TeamID != ""
}

// DecodePackageAttrs reads a strict package identity for publication.
func DecodePackageAttrs(data []byte) (PackageAttrs, error) {
	var p PackageAttrs
	if err := checkDuplicateKeys(data); err != nil {
		return p, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return PackageAttrs{}, err
	}
	return p, atEOF(dec)
}

func (p PackageAttrs) validate(k ArtifactKind) error {
	if p.MinSDK < 0 || p.VersionCode < 0 || (p.CertificateSHA256 != "" && !isHex(p.CertificateSHA256, sha256.Size)) {
		return fmt.Errorf("%w: invalid package attributes", ErrMalformedManifest)
	}
	switch k {
	case KindAPK:
		if strings.TrimSpace(p.ApplicationID) == "" || p.VersionCode == 0 || p.CertificateSHA256 == "" {
			return fmt.Errorf("%w: missing application ID, version code or certificate digest", ErrMalformedManifest)
		}
	case KindMSI:
		if p.NamesSigner() && (strings.TrimSpace(p.SignerSubject) == "" || p.CertificateSHA256 == "") {
			return fmt.Errorf("%w: missing signer subject or certificate digest", ErrMalformedManifest)
		}
	case KindPKG:
		if p.NamesSigner() && strings.TrimSpace(p.TeamID) == "" {
			return fmt.Errorf("%w: missing team ID", ErrMalformedManifest)
		}
	default:
	}
	return nil
}

// Mirror is a further location of an artifact, given in full by the signed
// manifest, so that clients need no rule to build it and publishers can add
// and change locations without updating clients.
type Mirror struct {
	// URL is the absolute http or https URL of the file. It has no
	// credentials and no fragment.
	URL string `json:"url"`
	// PartSize splits the file for a host that limits the size of one file: the
	// mirror holds consecutive pieces of PartSize bytes, the last one possibly
	// shorter, at the URLs from [Mirror.Files]. The size and digests of the
	// artifact stay those of the whole file. Zero means one file; otherwise
	// PartSize must be below the artifact size.
	PartSize int64 `json:"part_size,omitempty"`
}

// Files returns the URLs of a file of the given size in order: URL itself,
// or URL.001, URL.002 and so on if the file is split.
func (m Mirror) Files(size int64) []string {
	if m.PartSize <= 0 {
		return []string{m.URL}
	}
	var files []string
	for i, left := int64(0), size; left > 0; i, left = i+1, left-m.PartSize {
		files = append(files, m.file(i))
	}
	return files
}

// file returns the URL of piece i, or of the file if it is not split.
func (m Mirror) file(i int64) string {
	if m.PartSize <= 0 {
		return m.URL
	}
	return fmt.Sprintf("%s.%03d", m.URL, i+1)
}

func (m Mirror) validate(size int64) error {
	u, err := url.Parse(m.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || strings.Contains(m.URL, "#") {
		return fmt.Errorf("%w: invalid mirror URL", ErrMalformedManifest)
	}
	if m.PartSize < 0 || (m.PartSize > 0 && (m.PartSize >= size || strings.Contains(m.URL, "?") || u.Path == "" || strings.HasSuffix(u.Path, "/"))) {
		return fmt.Errorf("%w: cannot split into parts of %d bytes: %d bytes at %s", ErrMalformedManifest, m.PartSize, size, u.Redacted())
	}
	return nil
}

// CheckArtifacts validates the release matrix before publication.
func (r *Release) CheckArtifacts() error {
	type key struct {
		name, os, arch, variant string
		kind                    ArtifactKind
	}
	seen := map[key]bool{}
	for i := range r.Artifacts {
		a := &r.Artifacts[i]
		if err := a.validate(); err != nil {
			return err
		}
		kind, _ := a.resolveKind()
		k := key{a.Name, a.OS, a.Arch, a.Variant, kind}
		if seen[k] {
			return fmt.Errorf("%w: duplicate %s artifact %s for %s/%s/%s", ErrMalformedManifest, kind, a.Name, a.OS, a.Arch, a.Variant)
		}
		seen[k] = true
	}
	return nil
}

// FilePin identifies an uncompressed file by exact byte length and SHA-256.
type FilePin struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

func (r *Resolution) unpack(ctx context.Context, dst string, opts DownloadOptions) (*os.File, error) {
	pin := r.artifact.Unpacked
	limit := opts.MaxUnpackedSize
	if limit < 0 {
		return nil, ErrInvalid
	}
	if limit == 0 {
		limit = 1 << 30
	}
	if pin.Size > limit {
		return nil, fmt.Errorf("%w: unpacked size %d, limit %d", ErrTooLarge, pin.Size, limit)
	}
	cache := opts.CompressedPath
	switch cache {
	case "":
		dir, err := os.MkdirTemp("", "selfupdate-")
		if err != nil {
			return nil, err
		}
		cache = filepath.Join(dir, "transfer")
		defer func() { _ = os.Remove(cache); _ = os.Remove(dir) }()
	case dst:
		return nil, ErrInvalid
	}
	compressed, err := r.Download(ctx, cache, opts)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(compressed)
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(reader)
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			closeQuietly(out)
			_ = os.Remove(dst)
		}
	}()
	expected := Artifact{Size: pin.Size, SHA256: pin.SHA256}
	if err = verifyStream(ctx, reader, out, &expected); err != nil {
		return nil, err
	}
	if err = out.Sync(); err != nil {
		return nil, err
	}
	if _, err = out.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err = r.fresh(ctx); err != nil {
		return nil, err
	}
	ok = true
	return out, nil
}
