//go:build unix

package pca

import (
	"io/fs"
	"testing"
	"time"
)

type dsFakeInfo struct{}

func (dsFakeInfo) Name() string       { return "x" }
func (dsFakeInfo) Size() int64        { return 0 }
func (dsFakeInfo) Mode() fs.FileMode  { return 0 }
func (dsFakeInfo) ModTime() time.Time { return time.Time{} }
func (dsFakeInfo) IsDir() bool        { return false }
func (dsFakeInfo) Sys() any           { return nil }

// durable_state_unix.go dsLinkCount: a FileInfo that carries no Stat_t reports (0, false).
func TestDsLinkCountNoStat(t *testing.T) {
	if n, ok := dsLinkCount("x", dsFakeInfo{}); ok || n != 0 {
		t.Fatalf("got %d %v", n, ok)
	}
}
