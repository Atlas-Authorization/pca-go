package pca

import (
	"os"
	"testing"
	"time"
)

// A lock file that cannot be created for a reason other than "already held" is that error at once, not a lock timeout.
func TestM3xCibaDirKvLockCreateErrorIsReportedNotTimedOut(t *testing.T) {
	dir := t.TempDir()
	kv, err := NewDirectoryKv(dir, 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	ok, err := kv.PutIfEquals("k", nil, "v")
	if ok || err == nil {
		t.Fatalf("got %v %v", ok, err)
	}
	if cibaKillCode(err) == ApprovalLockTimeout {
		t.Fatalf("a missing directory was reported as a lock timeout: %v", err)
	}
}
