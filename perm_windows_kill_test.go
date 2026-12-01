//go:build windows

package pca

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestL2dWinCreateOwnerOnlySharesTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	h, err := CreateOwnerOnly(p, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	g, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("the handle must share read and write: %v", err)
	}
	g.Close()
	if err := os.Remove(p); err != nil {
		t.Fatalf("the handle must share delete: %v", err)
	}
}

func TestL2dWinCreateOwnerOnlyDispositions(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "f")
	if err := os.WriteFile(p, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := CreateOwnerOnly(p, os.O_RDWR|os.O_CREATE)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if b, _ := os.ReadFile(p); string(b) != "abc" {
		t.Fatalf("O_CREATE alone must keep the content: %q", b)
	}
	f, err = CreateOwnerOnly(p, os.O_RDONLY|os.O_EXCL)
	if err != nil {
		t.Fatalf("O_EXCL without O_CREATE opens an existing file: %v", err)
	}
	f.Close()
	if b, _ := os.ReadFile(p); string(b) != "abc" {
		t.Fatalf("content: %q", b)
	}
	f, err = CreateOwnerOnly(p, os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if n, err := f.Read(buf); err != nil || string(buf[:n]) != "abc" {
		t.Fatalf("a read-only handle reads: %q %v", buf[:n], err)
	}
	f.Close()
	absent := filepath.Join(d, "absent")
	if g, err := CreateOwnerOnly(absent, os.O_WRONLY|os.O_TRUNC); err == nil {
		g.Close()
		t.Fatal("O_TRUNC without O_CREATE must not create a file")
	}
	if _, err := os.Stat(absent); err == nil {
		t.Fatal("the file was created")
	}
	f, err = CreateOwnerOnly(absent, os.O_WRONLY|os.O_CREATE)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if g, err := CreateOwnerOnly(absent, os.O_WRONLY|os.O_CREATE|os.O_EXCL); err == nil {
		g.Close()
		t.Fatal("O_CREATE|O_EXCL on an existing file must fail")
	}
}

func TestL2dWinNameWithNULIsInvalid(t *testing.T) {
	if _, err := CreateOwnerOnly("bad\x00name", os.O_RDONLY); err != syscall.EINVAL {
		t.Fatalf("got %v", err)
	}
	if err := MkdirAllOwnerOnly("bad\x00name"); err != syscall.EINVAL {
		t.Fatalf("got %v", err)
	}
}

func TestL2dWinMkdirAllOwnerOnlyErrors(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := MkdirAllOwnerOnly(filepath.Join(f, "sub", "deep"))
	pe, ok := err.(*os.PathError)
	if !ok || pe.Op != "mkdir" || pe.Path != f || pe.Err.Error() != "not a directory" {
		t.Fatalf("got %#v", err)
	}
	err = MkdirAllOwnerOnly(filepath.Join(d, "a<b"))
	if pe, ok := err.(*os.PathError); !ok || pe.Op != "mkdir" {
		t.Fatalf("an invalid name must fail the create: %#v", err)
	}
}
