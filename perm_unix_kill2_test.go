//go:build !windows

package pca

import (
	"path/filepath"
	"testing"
)

func TestP5xOwnerOnlyMissingPathIsAnError(t *testing.T) {
	if err := OwnerOnly(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a path that cannot be stat'ed must be refused")
	}
}
