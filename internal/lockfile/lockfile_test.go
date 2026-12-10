package lockfile

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireExcludesAndWaits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "x.lock")
	ctx := context.Background()
	release, err := Acquire(ctx, path, 10*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	// flock locks belong to the open file description, so a second open in the same
	// process contends like another process would.
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	waited := false
	if _, err := Acquire(short, path, 10*time.Millisecond, func() { waited = true }); !errors.Is(err, context.DeadlineExceeded) || !waited {
		t.Fatalf("a held lock should block until the deadline: %v waited=%v", err, waited)
	}
	go func() { time.Sleep(50 * time.Millisecond); release() }()
	r2, err := Acquire(ctx, path, 10*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("should get the lock after release: %v", err)
	}
	r2()
}
