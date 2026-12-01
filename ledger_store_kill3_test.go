package pca

import (
	"errors"
	"math"
	"testing"
)

func kill3LedCode(err error) (string, string) {
	var le *LedgerStoreError
	if errors.As(err, &le) {
		return le.Code, le.Message
	}
	return "", ""
}

type kill3FailSize struct{ LedgerStore }

func (kill3FailSize) Size() (int, error) { return 0, errors.New("boom") }

type kill3BlankCommit struct{ LedgerStore }

func (kill3BlankCommit) Size() (int, error)                { return 1, nil }
func (kill3BlankCommit) Read(from, to int) ([]string, error) { return []string{""}, nil }
func (kill3BlankCommit) Checkpoints(from int) ([]map[string]any, error) {
	return nil, nil
}

type kill3Conflict struct{ LedgerStore }

func (kill3Conflict) AppendCheckpoint(expected int, cp map[string]any) (map[string]any, error) {
	return map[string]any{"outcome": "conflict", "reason": "r"}, nil
}

func kill3OpenLedger(t *testing.T, mk func(LedgerStore) LedgerStore, clock func() float64) (*StoredLedger, *MemoryAtomicKV) {
	t.Helper()
	kv := NewMemoryAtomicKV()
	st, err := NewKvLedgerStore(kv)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var store LedgerStore = st
	if mk != nil {
		store = mk(st)
	}
	l, err := OpenStoredLedger(StoredLedgerOptions{Store: store, Guardian: g, InstanceID: "inst", Principal: "pr", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return l, kv
}

func kill3SetDoc(kv *MemoryAtomicKV, doc string) {
	_ = kv.Update(LedgerDocKey, func(prev []byte) []byte { return []byte(doc) })
}

func TestKill3LedgerAppendCheckpointRefusesCorruptDoc(t *testing.T) {
	kv := NewMemoryAtomicKV()
	st, _ := NewKvLedgerStore(kv)
	kill3SetDoc(kv, `{"v":2}`)
	if _, err := st.appendCheckpointAny(0, map[string]any{"sth": map[string]any{}}); err == nil {
		t.Fatal("a corrupt document accepted a checkpoint")
	}
}

func TestKill3LedgerOpenErrors(t *testing.T) {
	g, _ := NewKeyPair()
	st, _ := NewKvLedgerStore(NewMemoryAtomicKV())
	if _, err := OpenStoredLedger(StoredLedgerOptions{Store: st}); func() bool { c, _ := kill3LedCode(err); return c != "guardian_key_missing" }() {
		t.Fatalf("nil guardian: %v", err)
	}
	if _, err := OpenStoredLedger(StoredLedgerOptions{Store: st, Guardian: &KeyPair{}}); func() bool { c, _ := kill3LedCode(err); return c != "guardian_key_missing" }() {
		t.Fatalf("empty guardian: %v", err)
	}
	_, err := OpenStoredLedger(StoredLedgerOptions{Store: kill3FailSize{st}, Guardian: g})
	if c, m := kill3LedCode(err); c != "store_unavailable" || m != "boom" {
		t.Fatalf("size failure: %v", err)
	}
	_, err = OpenStoredLedger(StoredLedgerOptions{Store: kill3BlankCommit{st}, Guardian: g})
	if c, _ := kill3LedCode(err); c != "store_unavailable" {
		t.Fatalf("blank commit: %v", err)
	}
}

func TestKill3LedgerRollbackUsesLargestCheckpoint(t *testing.T) {
	kv := NewMemoryAtomicKV()
	kill3SetDoc(kv, `{"v":1,"commits":["`+ledCm(0)+`"],"checkpoints":[{"sth":{"size":2}},{"sth":{"size":1}}]}`)
	st, _ := NewKvLedgerStore(kv)
	g, _ := NewKeyPair()
	_, err := OpenStoredLedger(StoredLedgerOptions{Store: st, Guardian: g, InstanceID: "inst", Principal: "pr"})
	if c, _ := kill3LedCode(err); c != "rollback" {
		t.Fatalf("%v", err)
	}
}

func TestKill3LedgerAppendProofsAndCatchUp(t *testing.T) {
	l, kv := kill3OpenLedger(t, nil, nil)
	for i := 0; i < 2; i++ {
		if idx, err := l.Append("commit-" + itoa(i)); err != nil || idx != i {
			t.Fatalf("append %d: %d %v", i, idx, err)
		}
	}
	if _, err := l.inclusionAny("x"); err == nil {
		t.Fatal("non-integer inclusion index accepted")
	}
	if _, err := l.consistencyAny("x"); err == nil {
		t.Fatal("non-integer consistency size accepted")
	}
	kill3SetDoc(kv, `{"v":1,"commits":[],"checkpoints":[]}`)
	if c, _ := kill3LedCode(l.CatchUp()); c != "rollback" {
		t.Fatalf("catch up after the store shrank: %q", c)
	}
}

func TestKill3LedgerCheckpointClockAndConflict(t *testing.T) {
	l, _ := kill3OpenLedger(t, nil, func() float64 { return math.NaN() })
	if _, err := l.Append("c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Checkpoint(); func() bool { c, _ := kill3LedCode(err); return c != "clock_invalid" }() {
		t.Fatalf("%v", err)
	}
	l, _ = kill3OpenLedger(t, func(s LedgerStore) LedgerStore { return kill3Conflict{s} }, func() float64 { return 1_800_000_000_000 })
	if _, err := l.Append("c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Checkpoint(); func() bool { c, m := kill3LedCode(err); return c != "conflict" || m != "r" }() {
		t.Fatalf("%v", err)
	}
}

func TestKill3SignTreeHeadRefusals(t *testing.T) {
	g, _ := NewKeyPair()
	head := map[string]any{"instance_id": "i", "principal": "p", "size": 1, "root": "r", "prev_root": "", "timestamp": 1.0}
	if _, err := SignTreeHead(nil, head, nil); err == nil || err.Error() != "signTreeHead: a guardian key is required" {
		t.Fatalf("%v", err)
	}
	if _, err := SignTreeHead(&KeyPair{}, head, nil); err == nil || err.Error() != "signTreeHead: a guardian key is required" {
		t.Fatalf("%v", err)
	}
	for _, k := range []string{"size", "root"} {
		h := map[string]any{}
		for kk, v := range head {
			h[kk] = v
		}
		delete(h, k)
		if _, err := SignTreeHead(g, h, nil); err == nil || err.Error() != "signTreeHead: the head lacks "+k {
			t.Fatalf("missing %s: %v", k, err)
		}
		h[k] = nil
		if _, err := SignTreeHead(g, h, nil); err == nil || err.Error() != "signTreeHead: the head lacks "+k {
			t.Fatalf("nil %s: %v", k, err)
		}
	}
}
