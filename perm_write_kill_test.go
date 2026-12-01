package pca

import (
	"os"
	"testing"
)

// perm_write.go WriteFileOwnerOnly: a failed write is reported even when the close succeeds (/dev/full fails every write).
func TestWriteFileOwnerOnlyReportsWriteError(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full")
	}
	if err := WriteFileOwnerOnly("/dev/full", []byte("x")); err == nil {
		t.Fatal("write to a full device must fail")
	}
}
