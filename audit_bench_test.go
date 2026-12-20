package selfupdate

import (
	"bytes"
	"testing"
)

func BenchmarkAuditDownloadCached(b *testing.B) {
	data := bytes.Repeat([]byte("x"), 64<<10)
	a := artifactFor("app", "artifact", FormatRaw, data)
	dst := Buffer{b: bytes.Clone(data)}
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for b.Loop() {
		if err := DownloadTo(b.Context(), memSource{}, a, &dst, DownloadOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuditDownloadTransfer(b *testing.B) {
	data := bytes.Repeat([]byte("x"), 64<<10)
	a := artifactFor("app", "artifact", FormatRaw, data)
	src := memSource{data: map[string][]byte{a.URL: data}}
	dst := Buffer{b: make([]byte, 0, len(data))}
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for b.Loop() {
		if err := dst.Truncate(0); err != nil {
			b.Fatal(err)
		}
		if err := DownloadTo(b.Context(), src, a, &dst, DownloadOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}
