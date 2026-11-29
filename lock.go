package selfupdate

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"time"

	"github.com/djylb/lifecycle/backoff"
	"github.com/djylb/timeshim"
)

// tryLock makes one attempt even when recovery's context has been canceled.
func (j Journal) tryLock(ctx context.Context, path string) (io.Closer, error) {
	return j.takeLock(context.WithoutCancel(ctx), path, false)
}

func (j Journal) lock(ctx context.Context, path string) (io.Closer, error) {
	return j.takeLock(ctx, path, true)
}

func (j Journal) takeLock(ctx context.Context, name string, wait bool) (io.Closer, error) {
	name, err := j.filePath(name)
	if err != nil {
		return nil, err
	}
	fsys := j.filesystem()
	retry := backoff.New(backoff.Config{Initial: time.Millisecond, Max: 50 * time.Millisecond, Factor: 2}, nil)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lock, err := fsys.Lock(name)
		if !wait || !errors.Is(err, fs.ErrExist) {
			return lock, err
		}
		timer := timeshim.NewTimer(timeshim.Or(j.Clock), retry.Next())
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
