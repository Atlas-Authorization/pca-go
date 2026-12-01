package pca

import (
	"errors"
	"math"
	"testing"
)

type p5LedHook struct {
	LedgerStore
	size func() (int, error)
	read func(from, to int) ([]string, error)
	cps  func(from int) ([]map[string]any, error)
	app  func(expected int, commits []string) (map[string]any, error)
}

func (h *p5LedHook) Size() (int, error) {
	if h.size != nil {
		return h.size()
	}
	return h.LedgerStore.Size()
}

func (h *p5LedHook) Read(from, to int) ([]string, error) {
	if h.read != nil {
		return h.read(from, to)
	}
	return h.LedgerStore.Read(from, to)
}

func (h *p5LedHook) Checkpoints(from int) ([]map[string]any, error) {
	if h.cps != nil {
		return h.cps(from)
	}
	return h.LedgerStore.Checkpoints(from)
}

func (h *p5LedHook) Append(expected int, commits []string) (map[string]any, error) {
	if h.app != nil {
		return h.app(expected, commits)
	}
	return h.LedgerStore.Append(expected, commits)
}

type p5FailKV struct{}

func (p5FailKV) Get(string) ([]byte, bool, error)         { return nil, false, errors.New("kvboom") }
func (p5FailKV) Update(string, func([]byte) []byte) error { return errors.New("kvboom") }

type p5GhostKV struct{}

func (p5GhostKV) Get(string) ([]byte, bool, error)         { return []byte("garbage"), false, nil }
func (p5GhostKV) Update(string, func([]byte) []byte) error { return nil }

func p5OpenHooked(t *testing.T, clock func() float64) (*StoredLedger, *MemoryAtomicKV, *p5LedHook) {
	t.Helper()
	var h *p5LedHook
	l, kv := kill3OpenLedger(t, func(s LedgerStore) LedgerStore { h = &p5LedHook{LedgerStore: s}; return h }, clock)
	return l, kv, h
}

func p5RawDoc(t *testing.T, kv *MemoryAtomicKV) string {
	t.Helper()
	raw, ok, err := kv.Get(LedgerDocKey)
	if err != nil || !ok {
		t.Fatalf("doc missing: %v %t", err, ok)
	}
	return string(raw)
}

func TestP5xLedgerNewStoreNeedsKV(t *testing.T) {
	st, err := NewKvLedgerStore(nil)
	if c, _ := kill3LedCode(err); c != "store_missing" || st != nil {
		t.Fatalf("got %v %t", err, st != nil)
	}
}

func TestP5xLedgerMissingKeyIgnoresReturnedBytes(t *testing.T) {
	st, err := NewKvLedgerStore(p5GhostKV{})
	if err != nil {
		t.Fatal(err)
	}
	n, err := st.Size()
	if err != nil || n != 0 {
		t.Fatalf("size %d %v", n, err)
	}
}

func TestP5xLedgerCheckpointCountErrorReturnsZero(t *testing.T) {
	st, _ := NewKvLedgerStore(p5FailKV{})
	n, err := st.CheckpointCount()
	if err == nil || n != 0 {
		t.Fatalf("got %d %v", n, err)
	}
}

func TestP5xLedgerNonAppendedOutcomesLeaveTheDocumentUntouched(t *testing.T) {
	kv := NewMemoryAtomicKV()
	st, _ := NewKvLedgerStore(kv)
	doc := `{"v":1, "commits":["a"], "checkpoints":[{"sth":{"size":0,"root":"r"}}]}`
	kill3SetDoc(kv, doc)
	r, err := st.appendAny(5, []any{"b"})
	if err != nil || r["outcome"] != "conflict" {
		t.Fatalf("conflict: %v %v", r, err)
	}
	if got := p5RawDoc(t, kv); got != doc {
		t.Fatalf("append conflict rewrote the document: %s", got)
	}
	r, err = st.appendAny(0, []any{"a"})
	if err != nil || r["outcome"] != "replayed" {
		t.Fatalf("replay: %v %v", r, err)
	}
	if got := p5RawDoc(t, kv); got != doc {
		t.Fatalf("append replay rewrote the document: %s", got)
	}
	r, err = st.appendCheckpointAny(5, map[string]any{"sth": map[string]any{"size": 0, "root": "r"}})
	if err != nil || r["outcome"] != "conflict" {
		t.Fatalf("checkpoint conflict: %v %v", r, err)
	}
	if got := p5RawDoc(t, kv); got != doc {
		t.Fatalf("checkpoint conflict rewrote the document: %s", got)
	}
}

func TestP5xLedgerCheckpointReplayRefusesUnhashablePosition(t *testing.T) {
	d := &ledgerDoc{commits: []string{"a"}, checkpoints: []map[string]any{{"sth": map[string]any{"size": jsNumber(0), "root": "r"}}}}
	r, err := ledgerDocCheckpoint(d, 0, map[string]any{"sth": map[string]any{"size": math.NaN()}})
	if err == nil {
		t.Fatalf("an unhashable checkpoint was compared: %v", r)
	}
}

func TestP5xLedgerNegativeCheckpointSizeFailsRootLookup(t *testing.T) {
	kv := NewMemoryAtomicKV()
	kill3SetDoc(kv, `{"v":1,"commits":[],"checkpoints":[{"sth":{"size":-1,"instance_id":"inst","principal":"pr","root":""}}]}`)
	st, _ := NewKvLedgerStore(kv)
	g, _ := NewKeyPair()
	_, err := OpenStoredLedger(StoredLedgerOptions{Store: st, Guardian: g, InstanceID: "inst", Principal: "pr"})
	if c, m := kill3LedCode(err); c != "store_unavailable" || m != "rootAt: size out of range" {
		t.Fatalf("got %v", err)
	}
}

func TestP5xLedgerLatestCheckpointAndClock(t *testing.T) {
	l, _ := kill3OpenLedger(t, nil, nil)
	if l.LatestCheckpoint() != nil {
		t.Fatal("a fresh ledger has a checkpoint")
	}
	if _, err := l.Append("c1"); err != nil {
		t.Fatal(err)
	}
	sth, err := l.Checkpoint()
	if err != nil {
		t.Fatalf("wall clock checkpoint: %v", err)
	}
	if ts, _ := jsNum(sth["timestamp"]); ts < 1.7e12 {
		t.Fatalf("timestamp %v", sth["timestamp"])
	}
	if got := l.LatestCheckpoint(); got == nil || got["root"] != sth["root"] {
		t.Fatalf("latest %v", got)
	}
}

func TestP5xLedgerClockRefusesBothInfinities(t *testing.T) {
	for _, inf := range []float64{math.Inf(1), math.Inf(-1)} {
		v := inf
		l, _ := kill3OpenLedger(t, nil, func() float64 { return v })
		if _, err := l.Append("c1"); err != nil {
			t.Fatal(err)
		}
		if _, err := l.Checkpoint(); func() bool { c, _ := kill3LedCode(err); return c != "clock_invalid" }() {
			t.Fatalf("inf %v: %v", v, err)
		}
	}
}

func TestP5xLedgerCommitsDoesNotHoldTheLock(t *testing.T) {
	l, _ := kill3OpenLedger(t, nil, nil)
	_ = l.Commits()
	if !l.mu.TryLock() {
		t.Fatal("Commits left the ledger locked")
	}
	l.mu.Unlock()
}

func TestP5xLedgerAppendBlankCommitIndexIsZero(t *testing.T) {
	l, _ := kill3OpenLedger(t, nil, nil)
	idx, err := l.Append("")
	if c, _ := kill3LedCode(err); c != "invalid_commit" || idx != 0 {
		t.Fatalf("got %d %v", idx, err)
	}
}

func TestP5xLedgerAppendRetriesExactlySixteenTimes(t *testing.T) {
	l, _, h := p5OpenHooked(t, nil)
	calls := 0
	h.app = func(expected int, commits []string) (map[string]any, error) {
		calls++
		if calls > 40 {
			return nil, errors.New("runaway")
		}
		return map[string]any{"outcome": "conflict", "size": jsNumber(0)}, nil
	}
	_, err := l.Append("c1")
	if c, m := kill3LedCode(err); c != "conflict" || m != "the log kept moving; could not append" || calls != 16 {
		t.Fatalf("calls %d: %v", calls, err)
	}
}

func TestP5xLedgerCheckpointSurfacesRollback(t *testing.T) {
	l, kv := kill3OpenLedger(t, nil, nil)
	if _, err := l.Append("c1"); err != nil {
		t.Fatal(err)
	}
	kill3SetDoc(kv, `{"v":1,"commits":[],"checkpoints":[]}`)
	_, err := l.Checkpoint()
	if c, _ := kill3LedCode(err); c != "rollback" {
		t.Fatalf("got %v", err)
	}
}

func TestP5xLedgerCatchUpFailures(t *testing.T) {
	l, _, h := p5OpenHooked(t, nil)
	h.size = func() (int, error) { return 1, nil }
	h.read = func(from, to int) ([]string, error) { return []string{""}, nil }
	if c, _ := kill3LedCode(l.CatchUp()); c != "store_unavailable" {
		t.Fatalf("blank commit not refused: %v", l.CatchUp())
	}
	h.size, h.read = nil, nil
	h.cps = func(from int) ([]map[string]any, error) { return nil, errors.New("cpboom") }
	if c, m := kill3LedCode(l.CatchUp()); c != "store_unavailable" || m != "cpboom" {
		t.Fatalf("checkpoint read error: %v", l.CatchUp())
	}
	h.cps = func(from int) ([]map[string]any, error) {
		return []map[string]any{{"sth": map[string]any{"size": jsNumber(0), "instance_id": "other", "principal": "pr", "root": ""}}}, nil
	}
	if c, _ := kill3LedCode(l.CatchUp()); c != "forged_checkpoint" {
		t.Fatalf("forged checkpoint not refused: %v", l.CatchUp())
	}
}
