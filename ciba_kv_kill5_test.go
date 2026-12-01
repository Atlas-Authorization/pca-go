package pca

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// A failed write of the temp file is reported and nothing is published: the temp path is a link to /dev/full, which fails every write.
func TestP7xCibaDirKvFailedWriteIsReportedAndNotPublished(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full")
	}
	dir := t.TempDir()
	kv, err := NewDirectoryKv(dir, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	f := cibaKillFile(dir, "k")
	tmp := fmt.Sprintf("%s.%d.tmp", f, os.Getpid())
	if err := os.Symlink("/dev/full", tmp); err != nil {
		t.Fatal(err)
	}
	if ok, err := kv.PutIfEquals("k", nil, "value"); ok || err == nil {
		t.Fatalf("a failed write must be an error: %v %v", ok, err)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatalf("nothing may be published: %v", err)
	}
	if _, err := os.Lstat(tmp); !os.IsNotExist(err) {
		t.Fatalf("the temp file must be removed: %v", err)
	}
}
