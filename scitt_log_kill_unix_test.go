//go:build unix

package pca

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestL12FileStoreCreatesWithMode0644(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	p := filepath.Join(t.TempDir(), "m.log")
	s, err := OpenScittFileLogStore(p)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v %v", st.Mode().Perm(), err)
	}
}
