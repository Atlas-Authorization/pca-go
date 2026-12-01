package pca

import (
	"errors"
	"testing"
)

type undoFlakyKV struct {
	*MemoryAtomicKV
	getErr, updErr, keysErr error
	ghost                   string
}

func (k *undoFlakyKV) Get(key string) ([]byte, bool, error) {
	if k.getErr != nil {
		return []byte(`{"v":1,"id":"a","state":"open","ver":0,"receipts":[]}`), true, k.getErr
	}
	return k.MemoryAtomicKV.Get(key)
}

func (k *undoFlakyKV) Update(key string, fn func(prev []byte) []byte) error {
	if k.updErr != nil {
		return k.updErr
	}
	return k.MemoryAtomicKV.Update(key, fn)
}

func (k *undoFlakyKV) Keys() ([]string, error) {
	if k.keysErr != nil {
		return nil, k.keysErr
	}
	keys, _ := k.MemoryAtomicKV.Keys()
	if k.ghost != "" {
		keys = append(keys, k.ghost)
	}
	return keys, nil
}

func undoKillRec(id string, ver float64) map[string]any {
	return map[string]any{"v": 1.0, "id": id, "state": "open", "ver": ver, "receipts": []any{}}
}

func undoKillStore(t *testing.T) (*KvUndoStore, *undoFlakyKV) {
	kv := &undoFlakyKV{MemoryAtomicKV: NewMemoryAtomicKV()}
	s, err := NewKvUndoStore(kv, false)
	if err != nil {
		t.Fatal(err)
	}
	return s, kv
}

func undoKillCorrupt(kv *undoFlakyKV, id string) {
	_ = kv.MemoryAtomicKV.Update(undoKvPrefix+id, func([]byte) []byte { return []byte(`{"v":2}`) })
}

func TestDsCmpStrOrder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"a", "ab", -1}, {"ab", "a", 1}, {"a", "a", 0}, {"a", "b", -1}, {"b", "a", 1}, {"abc", "a", 2}} {
		if got := dsCmpStr(c.a, c.b); got != c.want {
			t.Fatalf("dsCmpStr(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestUndoDecodeRecordRefusesEachMalformation(t *testing.T) {
	good := func() map[string]any { return undoKillRec("a", 0) }
	if r, err := undoDecodeRecord(good()); err != nil || r == nil {
		t.Fatalf("good record: %v", err)
	}
	if r, err := undoDecodeRecord(nil); r != nil || err != nil {
		t.Fatal("nil is no record")
	}
	bad := map[string]func(m map[string]any){
		"version":  func(m map[string]any) { m["v"] = 2.0 },
		"id":       func(m map[string]any) { m["id"] = "" },
		"state":    func(m map[string]any) { m["state"] = "nope" },
		"ver":      func(m map[string]any) { m["ver"] = 1.5 },
		"receipts": func(m map[string]any) { delete(m, "receipts") },
	}
	for name, f := range bad {
		m := good()
		f(m)
		_, err := undoDecodeRecord(m)
		var ue *UndoError
		if !errors.As(err, &ue) || ue.Code != "store_corrupt" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := undoDecodeRecord("text"); err == nil {
		t.Fatal("a non-object is corrupt")
	}
}

func TestKvUndoStoreCreateKeepsTheFirstRecord(t *testing.T) {
	s, kv := undoKillStore(t)
	if ok, ex, err := s.Create(undoKillRec("a", 0)); !ok || ex != nil || err != nil {
		t.Fatalf("first create: %v %v %v", ok, ex, err)
	}
	ok, ex, err := s.Create(undoKillRec("a", 7))
	if ok || err != nil || ex == nil {
		t.Fatalf("second create: %v %v %v", ok, ex, err)
	}
	if v, _ := jsNum(ex["ver"]); v != 0 {
		t.Fatalf("the existing record comes back: %v", ex["ver"])
	}
	got, _ := s.Get("a")
	if v, _ := jsNum(got["ver"]); v != 0 {
		t.Fatalf("a second create must not overwrite: %v", got["ver"])
	}
	if _, _, err := s.Create(undoKillRec("", 0)); err == nil {
		t.Fatal("an empty id is refused")
	}
	undoKillCorrupt(kv, "c")
	if ok, _, err := s.Create(undoKillRec("c", 0)); ok || err == nil {
		t.Fatalf("over a corrupt record: %v %v", ok, err)
	}
	kv.updErr = errors.New("update down")
	if ok, _, err := s.Create(undoKillRec("n", 0)); ok || err == nil {
		t.Fatalf("a failing kv: %v %v", ok, err)
	}
}

func TestKvUndoStoreReplace(t *testing.T) {
	s, kv := undoKillStore(t)
	if _, err := s.Replace("", 0, undoKillRec("", 1)); err == nil {
		t.Fatal("an empty id is refused")
	}
	if ok, err := s.Replace("a", 0, undoKillRec("b", 1)); ok || err == nil {
		t.Fatalf("the id cannot change: %v %v", ok, err)
	}
	if ok, err := s.Replace("a", 0, undoKillRec("a", 1)); ok || err != nil {
		t.Fatalf("a missing record is not replaced: %v %v", ok, err)
	}
	if g, _ := s.Get("a"); g != nil {
		t.Fatal("a failed replace must not create the record")
	}
	_, _, _ = s.Create(undoKillRec("a", 0))
	if ok, err := s.Replace("a", 5, undoKillRec("a", 6)); ok || err != nil {
		t.Fatalf("a stale version conflicts: %v %v", ok, err)
	}
	if ok, err := s.Replace("a", 0, undoKillRec("a", 1)); !ok || err != nil {
		t.Fatalf("the current version replaces: %v %v", ok, err)
	}
	if g, _ := s.Get("a"); g == nil || jsF(g["ver"]) != 1 {
		t.Fatalf("replaced record: %v", g)
	}
	undoKillCorrupt(kv, "c")
	if ok, err := s.Replace("c", 0, undoKillRec("c", 1)); ok || err == nil {
		t.Fatalf("over a corrupt record: %v %v", ok, err)
	}
	kv.updErr = errors.New("update down")
	if ok, err := s.Replace("a", 1, undoKillRec("a", 2)); ok || err == nil {
		t.Fatalf("a failing kv: %v %v", ok, err)
	}
}

func TestKvUndoStoreGetAndListErrors(t *testing.T) {
	s, kv := undoKillStore(t)
	_, _, _ = s.Create(undoKillRec("a", 0))
	_, _, _ = s.Create(undoKillRec("b", 0))
	kv.getErr = errors.New("read down")
	if r, err := s.Get("a"); r != nil || err == nil {
		t.Fatalf("a failing read: %v %v", r, err)
	}
	if r, err := s.List(UndoQuery{State: "open"}); r != nil || err == nil {
		t.Fatalf("a failing read in List: %v %v", r, err)
	}
	kv.getErr = nil
	kv.keysErr = errors.New("keys down")
	if r, err := s.List(UndoQuery{State: "open"}); r != nil || err == nil {
		t.Fatalf("failing keys: %v %v", r, err)
	}
	kv.keysErr = nil
	kv.ghost = undoKvPrefix + "0ghost"
	got, err := s.List(UndoQuery{State: "open"})
	if err != nil || len(got) != 2 || got[0]["id"] != "a" || got[1]["id"] != "b" {
		t.Fatalf("a vanished key is skipped and the rest listed in id order: %v %v", got, err)
	}
	kv.ghost = ""
	undoKillCorrupt(kv, "z")
	if r, err := s.List(UndoQuery{State: "open"}); r != nil || err == nil {
		t.Fatalf("a corrupt record fails the list: %v %v", r, err)
	}
}
