package pca

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestP1xRevocationEntryPrefixPartsMustBeNonEmpty(t *testing.T) {
	// the joined parts equal the value, so only the per-part check can refuse an empty part
	e := revKillEntry(func(e map[string]any) { e["kind"], e["value"], e["prefix"] = "prefix", "a,", []any{"a", ""} })
	if validRevocationEntry(e) {
		t.Fatalf("an empty prefix part must be refused: %v", e)
	}
}

func TestP1xFileStoreNamesAnUnparsableFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rev.json")
	if err := os.WriteFile(p, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := OpenFileRevocationStore(p)
	if err == nil || !strings.Contains(err.Error(), "cannot be read as JSON") {
		t.Fatalf("got %v", err)
	}
}

func TestP1xFileStoreRefusesWhatItCannotSerialize(t *testing.T) {
	s, err := OpenFileRevocationStore(filepath.Join(t.TempDir(), "rev.json"))
	if err != nil {
		t.Fatal(err)
	}
	bad := revKillEntry(func(e map[string]any) { e["extra"] = math.NaN() })
	if err := s.Add(bad); err == nil {
		t.Fatal("an entry that cannot be marshalled must not be acknowledged")
	}
	if all, _ := s.All(); len(all) != 0 {
		t.Fatalf("a failed write is rolled back: %v", all)
	}
}

func TestP1xFileStoreRemoveReportsAWriteFailure(t *testing.T) {
	s, err := OpenFileRevocationStore(filepath.Join(t.TempDir(), "missing-dir", "rev.json"))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Remove("cap", "c1"); ok || err == nil {
		t.Fatalf("a failed write is reported: %v %v", ok, err)
	}
}

func TestP1xFileStoreReportsAWriteError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/full")
	}
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "rev.json")
	if err := os.Symlink("/dev/full", p+".tmp"); err != nil {
		t.Fatal(err)
	}
	s, err := OpenFileRevocationStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add(revKillEntry(nil)); err == nil {
		t.Fatal("a write that fails with ENOSPC must be reported")
	}
	if all, _ := s.All(); len(all) != 0 {
		t.Fatalf("a failed write is rolled back: %v", all)
	}
}

func TestP1xRevokeNotBeforeNegativeZeroIsStoredAsZero(t *testing.T) {
	reg := NewRevocationRegistry(nil)
	e, err := reg.Revoke(map[string]any{"kind": "cap", "value": "c1", "revokedAt": jsNumber(5), "notBefore": math.Copysign(0, -1)})
	if err != nil {
		t.Fatal(err)
	}
	if nb, _ := e["notBefore"].(json.Number); string(nb) != "0" {
		t.Fatalf("notBefore = %v", e["notBefore"])
	}
}

func TestP1xCheckRevocationFailsClosedWithoutAStore(t *testing.T) {
	p := map[string]any{"cap_chain": []any{map[string]any{"id": "c1", "issuer": "i", "holder": "h"}}}
	now := 10.0
	for name, reg := range map[string]*RevocationRegistry{"nil registry": nil, "nil store": {}} {
		r := CheckRevocation(p, reg, &now)
		if !r.Revoked || !strings.Contains(r.Reason, "the revocation store failed") {
			t.Fatalf("%s: %+v", name, r)
		}
	}
}
