package releasesrc

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/djylb/selfupdate"
)

// Asset is one file for [Source.Pull].
type Asset struct {
	// Dest receives the content; it is required. On success it holds
	// exactly the verified file. Otherwise, and when the result is
	// Unchanged, its content means nothing; a prefix left by a failure is
	// resumed by the next Pull into the same Dest.
	Dest selfupdate.Dest
	// Name is the file name.
	Name string
	// HaveDigest is the lowercase hex SHA-256 of the copy already held, or
	// empty. A file with that digest is not downloaded again.
	HaveDigest string
	// Limit bounds the file in bytes; zero means 64 MiB.
	Limit int64
}

// Result is the outcome for one [Asset].
type Result struct {
	// Err is why no candidate succeeded, joined over all of them. The
	// other fields are meaningful only when it is nil.
	Err error
	// Name is the asset's name.
	Name string
	// Digest is the published lowercase hex SHA-256 of the file.
	Digest string
	// Version is the fixed or resolved release tag, or the first 12 digits
	// of Digest when no tag is known.
	Version string
	// Tag is the fixed or resolved release tag, or empty when none is
	// known and Version is a digest prefix.
	Tag string
	// URL is the candidate that answered, before redirects.
	URL string
	// Unchanged reports that Digest equals HaveDigest: nothing was
	// downloaded.
	Unchanged bool
}

type candidate struct {
	size                                      *int64
	url, checksumURL, digest, version, mirror string
}

// Pull fetches each asset, pinned by its published SHA-256 digest only
// (see the package documentation), and returns one result per asset in
// order. A failed asset does not keep later ones from being fetched.
//
// For a Release source it reads the release API once per call and tries
// the download site, which the API pins with the digest and size, and then
// the mirrors. A mirror uses the API's digest when the API answered, and
// else its own checksum file. A Direct source uses its two templates.
func (s *Source) Pull(ctx context.Context, assets []Asset) []Result {
	var rel *release
	var relErr error
	read := false
	results := make([]Result, len(assets))
	for i, a := range assets {
		r := &results[i]
		r.Name = a.Name
		switch {
		case ctx.Err() != nil:
			r.Err = ctx.Err()
			continue
		case !validName(a.Name) || a.Limit < 0 || a.Dest == nil || (a.HaveDigest != "" && !validDigest(a.HaveDigest)):
			r.Err = fmt.Errorf("%w: asset %q: needs a file name, a Dest, a non-negative limit and a hex SHA-256 HaveDigest or none", ErrInvalid, a.Name)
			continue
		}
		if s.repo != "" && !read {
			rel, relErr = s.release(ctx)
			read = true
		}
		*r = s.pull(ctx, a, rel, relErr)
	}
	return results
}

func (s *Source) pull(ctx context.Context, a Asset, rel *release, relErr error) Result {
	cands, err := s.candidates(a.Name, rel)
	if err != nil {
		return Result{Name: a.Name, Err: err}
	}
	var errs []error
	if relErr != nil {
		errs = append(errs, relErr)
	}
	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		r, err := s.try(ctx, a, c)
		if err == nil {
			return r
		}
		errs = append(errs, err)
	}
	return Result{Name: a.Name, Err: errors.Join(append(errs, ctx.Err())...)}
}

func (s *Source) try(ctx context.Context, a Asset, c candidate) (Result, error) {
	u, err := s.artifactURL(c)
	if err != nil {
		return Result{}, fmt.Errorf("releasesrc: %s: %w", c.url, err)
	}
	r := Result{Name: a.Name, URL: u, Digest: c.digest, Version: c.version, Tag: c.version}
	if c.checksumURL != "" {
		digest, err := s.checksum(ctx, c.checksumURL)
		if err != nil {
			return Result{}, err
		}
		r.Digest = digest
		r.Version = cmp.Or(r.Version, digest[:12])
	}
	if strings.EqualFold(a.HaveDigest, r.Digest) {
		r.Unchanged = true
		return r, nil
	}
	size := selfupdate.UnknownSize
	if c.size != nil {
		size = *c.size
	}
	art := selfupdate.Artifact{Name: a.Name, URL: u, SHA256: r.Digest, Size: size, Format: selfupdate.FormatRaw}
	o := selfupdate.DownloadOptions{DigestOnly: true, MaxSize: cmp.Or(a.Limit, defaultFileLimit)}
	if err := selfupdate.DownloadTo(ctx, s.http(u), art, a.Dest, o); err != nil {
		return Result{}, fmt.Errorf("releasesrc: %s: %w", u, err)
	}
	return r, nil
}

func (s *Source) candidates(name string, rel *release) ([]candidate, error) {
	if s.repo == "" {
		return []candidate{{url: expand(s.file, name), checksumURL: expand(s.sum, name)}}, nil
	}
	var out []candidate
	spec := candidate{version: s.tag}
	if rel != nil {
		a, ok := rel.assets[name]
		if !ok {
			return nil, fmt.Errorf("%w: release %s has no file %q", ErrMetadata, rel.tag, name)
		}
		sum, ok := strings.CutPrefix(a.Digest, "sha256:")
		if !ok || !validDigest(sum) {
			return nil, fmt.Errorf("%w: release %s has no unique SHA-256 digest for %q", ErrMetadata, rel.tag, name)
		}
		if a.Size == nil || *a.Size < 0 {
			return nil, fmt.Errorf("%w: release %s has no valid size for %q", ErrMetadata, rel.tag, name)
		}
		spec = candidate{
			url:    s.downloadURL(name, rel.tag),
			digest: strings.ToLower(sum), version: rel.tag, size: a.Size,
		}
		out = append(out, spec)
	}
	for _, m := range s.mirrors {
		c := spec
		c.url, c.mirror = s.mirror(m, name), m
		if rel == nil {
			c.checksumURL = c.url + checksumSuffix
		}
		out = append(out, c)
	}
	return out, nil
}
