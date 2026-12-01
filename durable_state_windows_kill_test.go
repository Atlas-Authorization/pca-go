//go:build windows

package pca

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

var l4bGetProcessHandleCount = syscall.NewLazyDLL("kernel32.dll").NewProc("GetProcessHandleCount")

func l4bHandleCount(t *testing.T) uint32 {
	t.Helper()
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		t.Fatal(err)
	}
	var n uint32
	if r, _, e := l4bGetProcessHandleCount.Call(uintptr(self), uintptr(unsafe.Pointer(&n))); r == 0 {
		t.Fatalf("GetProcessHandleCount: %v", e)
	}
	return n
}

// Every call releases the handle it opens: many calls do not grow the process handle count.
func TestL4bWinDsPidAliveReleasesItsHandle(t *testing.T) {
	pid := float64(os.Getpid())
	dsPidAlive(pid)
	before := l4bHandleCount(t)
	for i := 0; i < 60; i++ {
		if !dsPidAlive(pid) {
			t.Fatal("this process is alive")
		}
	}
	if grew := int(l4bHandleCount(t)) - int(before); grew > 20 {
		t.Fatalf("handle count grew by %d over 60 calls", grew)
	}
}

func TestL4bWinDsLinkCountReleasesItsHandle(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	dsLinkCount(p, fi)
	before := l4bHandleCount(t)
	for i := 0; i < 60; i++ {
		if n, ok := dsLinkCount(p, fi); !ok || n != 1 {
			t.Fatalf("got %d %v", n, ok)
		}
	}
	if grew := int(l4bHandleCount(t)) - int(before); grew > 20 {
		t.Fatalf("handle count grew by %d over 60 calls", grew)
	}
}

// The link count is read from a file other handles hold open for reading and writing.
func TestL4bWinDsLinkCountOfAnOpenFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, _ := f.Stat()
	if n, ok := dsLinkCount(p, fi); !ok || n != 1 {
		t.Fatalf("got %d %v", n, ok)
	}
}

// The link count is read even from a file another handle holds with no sharing at all (the query opens with no access rights).
func TestL4bWinDsLinkCountOfAnExclusivelyHeldFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	fi, _ := os.Stat(p)
	if n, ok := dsLinkCount(p, fi); !ok || n != 1 {
		t.Fatalf("got %d %v", n, ok)
	}
}

// A process that has exited but is still held open by a handle is not alive (its exit code is not STILL_ACTIVE).
func TestL4bWinDsPidAliveExitedButHeld(t *testing.T) {
	c := exec.Command(os.Args[0], "-test.run=^$")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	pid := c.Process.Pid
	h, err := syscall.OpenProcess(syscall.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	if ev, err := syscall.WaitForSingleObject(h, 20000); err != nil || ev != syscall.WAIT_OBJECT_0 {
		t.Fatalf("wait: %d %v", ev, err)
	}
	if dsPidAlive(float64(pid)) {
		t.Fatal("an exited process whose handle is still open is not alive")
	}
	_ = c.Wait()
}
