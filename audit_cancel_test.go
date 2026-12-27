package selfupdate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditDownloadCancellationBetweenChunks(t *testing.T) {
	data := bytes.Repeat([]byte("a"), 96<<10)
	a := artifactFor("app", "artifact", FormatRaw, data)
	src := memSource{data: map[string][]byte{a.URL: data}}
	var dst Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	err := DownloadTo(ctx, src, a, &dst, DownloadOptions{Progress: func(int64, int64) {
		calls++
		cancel()
	}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled local transfer = %v; wrote %d bytes in %d callbacks", err, len(dst.Bytes()), calls)
	}
	if calls != 1 || len(dst.Bytes()) == 0 || len(dst.Bytes()) >= len(data) {
		t.Fatalf("cancellation did not retain exactly one partial transfer: %d bytes, %d callbacks", len(dst.Bytes()), calls)
	}
	must(t, DownloadTo(t.Context(), src, a, &dst, DownloadOptions{}))
	if !bytes.Equal(dst.Bytes(), data) {
		t.Fatal("canceled transfer did not resume")
	}
}

func TestAuditDownloadCanceledBeforeCachedRead(t *testing.T) {
	data := []byte("already downloaded")
	a := artifactFor("app", "artifact", FormatRaw, data)
	var dst Buffer
	_, err := dst.Write(data)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	path := filepath.Join(t.TempDir(), "download")
	if _, err = Download(ctx, memSource{}, a, path, DownloadOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled download: %v", err)
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled download created a file: %v", err)
	}
	err = DownloadTo(ctx, memSource{}, a, &dst, DownloadOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled cached transfer = %v; want context.Canceled", err)
	}
}
