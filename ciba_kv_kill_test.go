package pca

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type cibaKillKv struct{ err error }

func (k cibaKillKv) Get(string) (string, bool, error) { return "", false, k.err }
func (k cibaKillKv) PutIfEquals(string, *string, string) (bool, error) {
	return true, nil
}

func cibaKillFile(dir, key string) string {
	h := sha256.Sum256([]byte(key))
	return filepath.Join(dir, hex.EncodeToString(h[:]))
}

func cibaKillCode(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestCibaKvStoreNeedsAKv(t *testing.T) {
	s, err := NewKvApprovalStore(nil)
	if s != nil || err == nil || err.Error() != "NewKvApprovalStore: kv is required" {
		t.Fatalf("got %v %v", s, err)
	}
}

func TestCibaKvCasPropagatesGetError(t *testing.T) {
	boom := errors.New("boom")
	s, _ := NewKvApprovalStore(cibaKillKv{err: boom})
	if ok, err := s.Cas("k", 0, "x"); ok || !errors.Is(err, boom) {
		t.Fatalf("got %v %v", ok, err)
	}
}

func TestCibaKvDecodeVersionRange(t *testing.T) {
	if v, err := cibaKVDecode(`{"version":9007199254740992,"value":1}`); err != nil || v.Version != 1<<53 {
		t.Fatalf("2^53: %+v %v", v, err)
	}
	if _, err := cibaKVDecode(`{"version":9007199254740994,"value":1}`); cibaKillCode(err) != ApprovalCorruptRecord {
		t.Fatalf("above 2^53: %v", err)
	}
	if v, err := cibaKVDecode(`{"version":1,"value":1}`); err != nil || v.Version != 1 {
		t.Fatalf("version 1: %+v %v", v, err)
	}
}

func TestCibaDirKvErrors(t *testing.T) {
	dir := t.TempDir()
	kv, err := NewDirectoryKv(dir, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	// a bad key reports not found
	if _, found, err := kv.Get(""); found || cibaKillCode(err) != ApprovalBadKey {
		t.Fatalf("empty key get: %v %v", found, err)
	}
	if ok, err := kv.PutIfEquals("", nil, "x"); ok || cibaKillCode(err) != ApprovalBadKey {
		t.Fatalf("empty key put: %v %v", ok, err)
	}
	// a read error other than "absent" is reported
	if err := os.Mkdir(cibaKillFile(dir, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, found, err := kv.Get("dir"); found || err == nil {
		t.Fatalf("directory read: %v %v", found, err)
	}
	// a lock that is never released times out as not written
	if err := os.WriteFile(cibaKillFile(dir, "locked")+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := kv.PutIfEquals("locked", nil, "x"); ok || cibaKillCode(err) != ApprovalLockTimeout {
		t.Fatalf("stale lock: %v %v", ok, err)
	}
}

// A zero timeout waits (5 s), so a lock released shortly after is waited out.
func TestCibaDirKvDefaultTimeoutWaitsForALock(t *testing.T) {
	dir := t.TempDir()
	kv, err := NewDirectoryKv(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	lock := cibaKillFile(dir, "k") + ".lock"
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		os.Remove(lock)
	}()
	if ok, err := kv.PutIfEquals("k", nil, "v"); !ok || err != nil {
		t.Fatalf("put after the lock cleared: %v %v", ok, err)
	}
}
