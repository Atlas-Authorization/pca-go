package pca

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestP7xCibaKvCasOverACorruptRecordIsNotApplied(t *testing.T) {
	s, dir := kvTestStore(t, 20*time.Millisecond)
	if ok, err := s.Cas("k", 0, "x"); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("expected one stored record, got %d", len(entries))
	}
	if err := os.WriteFile(filepath.Join(dir, entries[0].Name()), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Cas("k", 1, "y"); ok || cibaKillCode(err) != ApprovalCorruptRecord {
		t.Fatalf("cas over a corrupt record: %v %v", ok, err)
	}
}

func TestP7xCibaDirKvFailuresReturnTheZeroResult(t *testing.T) {
	dir := t.TempDir()
	kv, err := NewDirectoryKv(dir, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if v, found, err := kv.Get(""); v != "" || found || err == nil {
		t.Fatalf("bad key: %q %v %v", v, found, err)
	}
	if err := os.Mkdir(cibaKillFile(dir, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if v, found, err := kv.Get("dir"); v != "" || found || err == nil {
		t.Fatalf("directory read: %q %v %v", v, found, err)
	}
	// the lock is taken, then the current record cannot be read
	if ok, err := kv.PutIfEquals("dir", nil, "x"); ok || err == nil {
		t.Fatalf("a record that cannot be read: %v %v", ok, err)
	}
	if _, err := os.Stat(cibaKillFile(dir, "dir") + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("the lock must be released: %v", err)
	}
}

func TestP7xNewDirectoryKvRefusesAnUnusableDirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if kv, err := NewDirectoryKv(filepath.Join(file, "sub"), time.Second); err == nil || kv != nil {
		t.Fatalf("a directory under a regular file: %v %v", kv, err)
	}
}
