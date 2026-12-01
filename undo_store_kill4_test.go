package pca

import (
	"math"
	"testing"
)

func p7xUndoCode(err error) string {
	if ue, ok := err.(*UndoError); ok {
		return ue.Code
	}
	return ""
}

func TestP7xMemoryUndoStoreReplaceRefusals(t *testing.T) {
	s := NewMemoryUndoStore()
	if ok, err := s.Replace("a", 0, undoKillRec("b", 1)); ok || p7xUndoCode(err) != "invalid" {
		t.Fatalf("the id cannot change: %v %v", ok, err)
	}
	if ok, err := s.Replace("a", 0, undoKillRec("a", 1)); ok || err != nil {
		t.Fatalf("a missing record is not replaced: %v %v", ok, err)
	}
	if g, _ := s.Get("a"); g != nil {
		t.Fatal("a failed replace must not create the record")
	}
	if ok, _, err := s.Create(undoKillRec("a", 0)); !ok || err != nil {
		t.Fatalf("create: %v %v", ok, err)
	}
	if ok, err := s.Replace("a", 4, undoKillRec("a", 5)); ok || err != nil {
		t.Fatalf("a stale version conflicts: %v %v", ok, err)
	}
	if ok, err := s.Replace("a", 0, undoKillRec("a", 1)); !ok || err != nil {
		t.Fatalf("the current version replaces: %v %v", ok, err)
	}
}

func TestP7xKvUndoStoreRejectsUnparseableBytes(t *testing.T) {
	s, kv := undoKillStore(t)
	_ = kv.MemoryAtomicKV.Update(undoKvPrefix+"j", func([]byte) []byte { return []byte("not json") })
	if r, err := s.Get("j"); r != nil || p7xUndoCode(err) != "store_corrupt" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP7xKvUndoStoreReplaceRefusesAnUnencodableRecord(t *testing.T) {
	s, _ := undoKillStore(t)
	if ok, _, err := s.Create(undoKillRec("a", 0)); !ok || err != nil {
		t.Fatalf("create: %v %v", ok, err)
	}
	bad := undoKillRec("a", 1)
	bad["x"] = math.NaN()
	if ok, err := s.Replace("a", 0, bad); ok || err == nil {
		t.Fatalf("%v %v", ok, err)
	}
	if g, _ := s.Get("a"); g == nil || jsF(g["ver"]) != 0 {
		t.Fatalf("the stored record must be unchanged: %v", g)
	}
}

func TestP7xKvUndoStoreListIgnoresForeignKeys(t *testing.T) {
	s, kv := undoKillStore(t)
	if ok, _, err := s.Create(undoKillRec("a", 0)); !ok || err != nil {
		t.Fatalf("create: %v %v", ok, err)
	}
	_ = kv.MemoryAtomicKV.Update("other/key", func([]byte) []byte { return []byte("not json") })
	got, err := s.List(UndoQuery{State: "open"})
	if err != nil || len(got) != 1 || got[0]["id"] != "a" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP7xWithReceiptNeedsAKey(t *testing.T) {
	out, err := WithReceipt(undoKillRec("a", 0), "applied", "", 1, nil)
	if out != nil || p7xUndoCode(err) != "signer_missing" {
		t.Fatalf("%v %v", out, err)
	}
}
