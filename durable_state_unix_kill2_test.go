//go:build unix

package pca

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestP3xDsErrnoNameNamesEachErrno(t *testing.T) {
	cases := map[syscall.Errno]string{
		syscall.EPERM: "EPERM", syscall.ENOENT: "ENOENT", syscall.EIO: "EIO", syscall.EACCES: "EACCES", syscall.EEXIST: "EEXIST",
		syscall.EXDEV: "EXDEV", syscall.EROFS: "EROFS", syscall.EMLINK: "EMLINK", syscall.ENOSYS: "ENOSYS", syscall.ENOTSUP: "ENOTSUP",
	}
	for en, want := range cases {
		if got := dsErrnoName(en); got != want {
			t.Errorf("%v: got %q want %q", en, got, want)
		}
		wrapped := &os.PathError{Op: "open", Path: "x", Err: fmt.Errorf("wrap: %w", en)}
		if got := dsErrnoName(wrapped); got != want {
			t.Errorf("wrapped %v: got %q want %q", en, got, want)
		}
	}
	if got := dsErrnoName(syscall.EINVAL); got != "error" {
		t.Errorf("an unlisted errno: %q", got)
	}
	if got := dsErrnoName(errors.New("plain")); got != "error" {
		t.Errorf("a non-errno error: %q", got)
	}
}

func TestP3xDsFsyncDirOpensTheDirectory(t *testing.T) {
	if err := dsFsyncDir(t.TempDir()); err != nil {
		t.Fatalf("an existing directory: %v", err)
	}
	if err := dsFsyncDir(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a missing directory must fail")
	}
}

func TestP3xDsPidAliveRefusesNonIntegralAndOutOfRangePids(t *testing.T) {
	if !dsPidAlive(float64(os.Getpid())) {
		t.Fatal("this process is alive")
	}
	for _, pid := range []float64{1.5, float64(os.Getpid()) + 0.5, 1e10, -1e10} {
		if dsPidAlive(pid) {
			t.Errorf("pid %v must not be reported alive", pid)
		}
	}
}

// TestP3xDsKillSelfChild is the child body: it must die by SIGKILL and never return.
func TestP3xDsKillSelfChild(t *testing.T) {
	if os.Getenv("PCA_P3X_KILLSELF") == "" {
		return
	}
	dsKillSelf()
	os.Exit(0)
}

func TestP3xDsKillSelfDiesBySigkill(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestP3xDsKillSelfChild$")
	c.Env = append(os.Environ(), "PCA_P3X_KILLSELF=1")
	err := c.Run()
	if ctx.Err() != nil {
		t.Fatal("the child never died: dsKillSelf did not send SIGKILL")
	}
	ee, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("got %v", err)
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Fatalf("the child must die by SIGKILL, got %v", err)
	}
}
