//go:build !windows

package pca

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKillOwnerOnlyFileAndDirModes(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "secret")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := OwnerOnly(f); err != nil {
		t.Fatalf("0600 file must pass: %v", err)
	}
	if err := os.Chmod(f, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := OwnerOnly(f); err == nil {
		t.Fatal("0700 on a file must be refused")
	}
	d := filepath.Join(dir, "sub")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := OwnerOnly(d); err != nil {
		t.Fatalf("0700 dir must pass: %v", err)
	}
	if err := os.Chmod(d, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := OwnerOnly(d); err == nil {
		t.Fatal("0600 on a dir must be refused")
	}
	_ = os.Chmod(d, 0o700)
}
