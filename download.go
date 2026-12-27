package selfupdate

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
)

// ProgressFunc observes a transfer. It is called on the working goroutine,
// with no lock held, after each chunk; done counts bytes so far and total
// is the expected size, or [UnknownSize]. It must not block for long.
type ProgressFunc func(done, total int64)

// UnknownSize is the Size of an artifact pinned by digest only whose size
// was not published; see [DownloadOptions.DigestOnly].
const UnknownSize int64 = -1

// DownloadOptions controls [Download] and [DownloadTo]. The zero value
// downloads an artifact listed in a signed manifest.
type DownloadOptions struct {
	// CompressedPath optionally retains the verified gzip transfer and
	// interrupted prefixes across DownloadPackage calls. Use a separate
	// caller-owned scratch file. Empty uses private temporary storage.
	CompressedPath string
	// MaxUnpackedSize caps the signed output size for DownloadPackage.
	// Zero means 1 GiB. Negative values are invalid.
	MaxUnpackedSize int64
	// Progress observes the transfer; nil means none.
	Progress ProgressFunc
	// MaxSize bounds an artifact of [UnknownSize], and must then be set.
	// It also caps a published size. It is used with DigestOnly only.
	MaxSize int64
	// DigestOnly accepts an artifact whose digests were published without
	// a signed manifest, such as a checksum file next to a release asset.
	// This trust is weaker than a signed manifest: whoever can change the
	// place the digest was read from can change the content, and nothing
	// limits replays of an older digest. The artifact still needs a digest,
	// which is checked; its Size may be zero (an empty file) or
	// [UnknownSize], and the URL and Format rules stay the same.
	DigestOnly bool
}

// limit returns the most bytes a may have under o.
func (o *DownloadOptions) limit(a *Artifact) (int64, error) {
	if !o.DigestOnly {
		return a.Size, a.validate()
	}
	if err := a.validatePins(); err != nil {
		return 0, err
	}
	switch {
	case o.MaxSize < 0, a.Size < UnknownSize:
		return 0, fmt.Errorf("%w: artifact %s: negative size", ErrMalformedManifest, a.Name)
	case a.Size == UnknownSize && o.MaxSize == 0:
		return 0, fmt.Errorf("%w: artifact %s of unknown size without MaxSize", ErrMalformedManifest, a.Name)
	case a.Size == UnknownSize:
		return o.MaxSize, nil
	case o.MaxSize > 0 && a.Size > o.MaxSize:
		return 0, fmt.Errorf("%w: artifact %s of %d bytes, limit %d", ErrTooLarge, a.Name, a.Size, o.MaxSize)
	}
	return a.Size, nil
}

// Dest is where [DownloadTo] writes: content it can read back, rewind and
// truncate. An [*os.File] is one, a [Buffer] another.
type Dest interface {
	io.ReadWriteSeeker
	Truncate(size int64) error
}

// Buffer is an in-memory [Dest]. The zero value is empty and ready to use.
type Buffer struct {
	b   []byte
	off int64
}

// Bytes returns the content. It aliases the buffer until the next write.
func (m *Buffer) Bytes() []byte { return m.b }

// Read implements [io.Reader].
func (m *Buffer) Read(p []byte) (int, error) {
	if m.off >= int64(len(m.b)) {
		return 0, io.EOF
	}
	n := copy(p, m.b[m.off:])
	m.off += int64(n)
	return n, nil
}

// Write implements [io.Writer]. Writing past the end fills the gap with
// zeros.
func (m *Buffer) Write(p []byte) (int, error) {
	end := m.off + int64(len(p))
	if end > int64(len(m.b)) {
		m.b = append(m.b, make([]byte, end-int64(len(m.b)))...)
	}
	copy(m.b[m.off:], p)
	m.off = end
	return len(p), nil
}

// Seek implements [io.Seeker].
func (m *Buffer) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += m.off
	case io.SeekEnd:
		offset += int64(len(m.b))
	default:
		return 0, errors.New("selfupdate: Buffer.Seek: invalid whence")
	}
	if offset < 0 {
		return 0, errors.New("selfupdate: Buffer.Seek: negative position")
	}
	m.off = offset
	return offset, nil
}

// Truncate changes the size of the content to size, filling with zeros
// when it grows. The position does not change.
func (m *Buffer) Truncate(size int64) error {
	if size < 0 {
		return errors.New("selfupdate: Buffer.Truncate: negative size")
	}
	if size <= int64(len(m.b)) {
		m.b = m.b[:size]
		return nil
	}
	m.b = append(m.b, make([]byte, size-int64(len(m.b)))...)
	return nil
}

// Download copies the artifact a from src into the file dst, as
// [DownloadTo] does, and syncs it. On success it returns dst opened for
// reading, positioned at its start, so the verified content is read
// through the same open file it was checked in; the caller closes it.
func Download(ctx context.Context, src Source, a Artifact, dst string, o DownloadOptions) (_ *os.File, err error) {
	if _, err = o.limit(&a); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dst, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			closeQuietly(f)
		}
	}()
	if err = DownloadTo(ctx, src, a, f, o); err != nil {
		return nil, err
	}
	if err = f.Sync(); err != nil {
		return nil, err
	}
	return f, nil
}

// DownloadTo copies the artifact a from src into dst and checks it against
// the size and digests the artifact pins. On success dst holds exactly the
// content and is positioned at its start. On a mismatch dst is truncated
// and [ErrDigestMismatch] is returned, and so is it for content over the
// size bound with [ErrTooLarge]; on other errors it may hold a prefix,
// which a later call resumes from.
//
// If dst already holds a prefix of the content (an interrupted earlier
// call), only the rest is requested; a source that cannot resume starts
// over, and so does a resumed prefix that turns out not to match. A dst
// that already holds the whole content needs no request. Only the digests
// the artifact lists are computed.
// ctx is checked between reads, including reads of a cached prefix. A Source
// must make its own blocking reads cancelable.
func DownloadTo(ctx context.Context, src Source, a Artifact, dst Dest, o DownloadOptions) error {
	limit, err := o.limit(&a)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if _, err = dst.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := newHasher(a)
	have, err := io.Copy(h, downloadInput(ctx, dst, probeSize(limit)))
	if err != nil {
		return err
	}
	if have > limit {
		if err = restart(dst, h); err != nil {
			return err
		}
		have = 0
	}
	for resumed := have > 0; ; resumed = false {
		if err = ctx.Err(); err != nil {
			return err
		}
		complete := resumed && a.compare(have, h.sum()) == nil
		if !complete && (a.Size == UnknownSize || have < a.Size) {
			if have, err = fetch(ctx, src, a, dst, h, have, limit, o.Progress); err != nil {
				return err
			}
		}
		if err = a.compare(have, h.sum()); err == nil {
			break
		}
		if rerr := restart(dst, h); rerr != nil {
			return errors.Join(err, rerr)
		}
		if !resumed {
			return err
		}
		have = 0 // the kept prefix was bad: start over once
	}
	_, err = dst.Seek(0, io.SeekStart)
	return err
}

// fetch appends the artifact from offset have to f and returns its size,
// at most limit.
func fetch(ctx context.Context, src Source, a Artifact, f Dest, h *hasher, have, limit int64, progress ProgressFunc) (int64, error) {
	r, start, err := src.Open(ctx, a, have)
	if err != nil {
		return 0, err
	}
	defer closeQuietly(r)
	switch start {
	case have:
	case 0:
		if err = restart(f, h); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("selfupdate: source resumed at %d, not %d or 0", start, have)
	}
	if _, err = f.Seek(start, io.SeekStart); err != nil {
		return 0, err
	}
	w := &progressWriter{w: io.MultiWriter(f, h), done: start, total: a.Size, fn: progress}
	n, err := io.Copy(w, downloadInput(ctx, r, probeSize(limit-start)))
	if err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	switch got := start + n; {
	case got > limit: // never a prefix worth keeping
		return 0, errors.Join(fmt.Errorf("%w: more than %d bytes", ErrTooLarge, limit), restart(f, h))
	case a.Size != UnknownSize && got < a.Size:
		return 0, fmt.Errorf("selfupdate: download ended after %d of %d bytes: %w", got, a.Size, io.ErrUnexpectedEOF)
	default:
		return got, nil
	}
}

type downloadReader struct {
	ctx context.Context //nolint:containedctx // io.Reader carries the transfer context between reads.
	io.LimitedReader
}

func downloadInput(ctx context.Context, r io.Reader, n int64) *downloadReader {
	return &downloadReader{ctx: ctx, LimitedReader: io.LimitedReader{R: r, N: n}}
}

func (r *downloadReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.LimitedReader.Read(p)
}

func restart(f Dest, h *hasher) error {
	h.reset()
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err := f.Seek(0, io.SeekStart)
	return err
}

// hasher computes the digests an artifact lists, and only those.
type hasher struct {
	s256, s512 hash.Hash
}

func newHasher(a Artifact) *hasher {
	h := &hasher{}
	if a.SHA256 != "" {
		h.s256 = sha256.New()
	}
	if a.SHA512 != "" {
		h.s512 = sha512.New()
	}
	return h
}

func (h *hasher) Write(p []byte) (int, error) {
	if h.s256 != nil {
		h.s256.Write(p)
	}
	if h.s512 != nil {
		h.s512.Write(p)
	}
	return len(p), nil
}

func (h *hasher) reset() {
	if h.s256 != nil {
		h.s256.Reset()
	}
	if h.s512 != nil {
		h.s512.Reset()
	}
}

// sum returns the digests computed; the others stay zero.
func (h *hasher) sum() Digests {
	var d Digests
	if h.s256 != nil {
		h.s256.Sum(d.SHA256[:0])
	}
	if h.s512 != nil {
		h.s512.Sum(d.SHA512[:0])
	}
	return d
}

// DigestFile returns the size and both digests of the file at p, as a
// publisher needs them to describe an artifact.
func DigestFile(p string) (int64, Digests, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, Digests{}, err
	}
	defer closeQuietly(f)
	h := &hasher{s256: sha256.New(), s512: sha512.New()}
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, Digests{}, err
	}
	return n, h.sum(), nil
}

type progressWriter struct {
	w           io.Writer
	fn          ProgressFunc
	done, total int64
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.done += int64(n)
	if p.fn != nil && n > 0 {
		p.fn(p.done, p.total)
	}
	return n, err
}
