package pca

import (
	"math"
	"testing"
)

// No stored record at all decodes to no record and no error.
func TestN6xUndoDecodeRecordNilIsNoRecord(t *testing.T) {
	if r, err := undoDecodeRecord(nil); r != nil || err != nil {
		t.Fatalf("got %v %v", r, err)
	}
}

// A record that cannot be encoded is refused at Create.
func TestN6xKvUndoStoreCreateRefusesUnencodableRecord(t *testing.T) {
	s, _ := undoKillStore(t)
	rec := undoKillRec("a", 0)
	rec["x"] = math.NaN()
	if ok, ex, err := s.Create(rec); ok || ex != nil || err == nil {
		t.Fatalf("got %v %v %v", ok, ex, err)
	}
}

// A number outside float64 range in an extra member is read as a number (decoded with UseNumber), not as a corrupt record.
func TestN6xKvUndoStoreGetKeepsOutOfRangeNumber(t *testing.T) {
	s, kv := undoKillStore(t)
	_ = kv.MemoryAtomicKV.Update(undoKvPrefix+"a", func([]byte) []byte {
		return []byte(`{"v":1,"id":"a","state":"open","ver":0,"receipts":[],"x":1e999}`)
	})
	r, err := s.Get("a")
	if err != nil || r == nil {
		t.Fatalf("got %v %v", r, err)
	}
}
