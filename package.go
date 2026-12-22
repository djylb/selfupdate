package selfupdate

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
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
	KindImage   ArtifactKind = "image"
	KindFile    ArtifactKind = "file"
	KindMSI     ArtifactKind = "msi"
	KindPKG     ArtifactKind = "pkg"
	KindDEB     ArtifactKind = "deb"
	KindRPM     ArtifactKind = "rpm"
	KindAPK     ArtifactKind = "apk"
)

const packageCapability = "selfupdate:package"

func (k ArtifactKind) isPackage() bool {
	return k != "" && k != KindFile && k != KindImage && k != KindArchive
}

func validPackageName(k ArtifactKind) bool {
	return k == ArtifactKind(strings.ToLower(string(k))) && validIdents(string(k), false)
}

// PackageAttrs describes the expected platform identity. The caller must
// verify it using the platform's package and code signing APIs.
type PackageAttrs struct {
	ApplicationID     string `json:"application_id,omitempty"`
	CertificateSHA256 string `json:"certificate_sha256,omitempty"`
	ABI               string `json:"abi,omitempty"`
	SignerSubject     string `json:"signer_subject,omitempty"`
	TeamID            string `json:"team_id,omitempty"`
	VersionCode       int64  `json:"version_code,omitempty"`
	MinSDK            int    `json:"min_sdk,omitempty"`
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
		if strings.TrimSpace(p.SignerSubject) == "" || p.CertificateSHA256 == "" {
			return fmt.Errorf("%w: missing signer subject or certificate digest", ErrMalformedManifest)
		}
	case KindPKG:
		if strings.TrimSpace(p.TeamID) == "" {
			return fmt.Errorf("%w: missing team ID", ErrMalformedManifest)
		}
	default:
	}
	return nil
}

// MirrorSource names an artifact repository understood by the caller.
type MirrorSource struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
}

// MirrorRef pins a file to a full hexadecimal repository commit ID.
type MirrorRef struct {
	Commit string `json:"commit"`
}

// MirrorFunc binds a signed repository and revision to a transport. Return
// nil to decline a mirror. Only Open and optional URL discovery are used.
type MirrorFunc func(MirrorSource, MirrorRef) Source

func (m *Manifest) checkSources() error {
	ids := map[string]bool{}
	for _, s := range m.Sources {
		if strings.TrimSpace(s.ID) == "" || ids[s.ID] || !fs.ValidPath(s.Repository) || s.Repository == "." || strings.ContainsAny(s.Repository, "\\@?#:% ") {
			return fmt.Errorf("%w: invalid or duplicate mirror %q", ErrMalformedManifest, s.ID)
		}
		ids[s.ID] = true
	}
	for i := range m.Releases {
		for j := range m.Releases[i].Artifacts {
			for id, ref := range m.Releases[i].Artifacts[j].Mirror {
				if !ids[id] || (!isHex(ref.Commit, 20) && !isHex(ref.Commit, sha256.Size)) {
					return fmt.Errorf("%w: unknown mirror or invalid commit for %q", ErrMalformedManifest, id)
				}
			}
		}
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
