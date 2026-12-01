package pca

import (
	"errors"
	"math"
	"testing"
)

func p8xBondPlan(amount, maxAmount float64) map[string]any {
	p := bskPlan("none", "open", amount, maxAmount)
	p["open"].(map[string]any)["maxOpenClaims"] = 5.0
	return p
}

func p8xBondDocWithOpen(amount float64) *bdoc {
	d := bdocEmpty()
	d.bondOrder = []string{"x"}
	d.bonds["x"] = map[string]any{"claimId": "x", "depositor": "d", "amount": amount, "status": "open", "records": []any{map[string]any{"claimId": "x"}}}
	return d
}

// The aggregate cap counts the depositor's already open bonds plus the new one.
func TestP8xBondCommitAggregateCapAddsExistingOpenBonds(t *testing.T) {
	out, err := bdocCommit(p8xBondDocWithOpen(4), p8xBondPlan(5, 8), 1)
	if err != nil || out["outcome"] != "conflict" {
		t.Fatalf("4 + 5 over a cap of 8: %v %v", out, err)
	}
	out, err = bdocCommit(p8xBondDocWithOpen(4), p8xBondPlan(5, 9), 1)
	if err != nil || out["outcome"] != "committed" {
		t.Fatalf("4 + 5 on a cap of 9: %v %v", out, err)
	}
}

// A total that overflows to infinity is never within the cap, even an infinite one.
func TestP8xBondCommitOverflowingTotalIsRefused(t *testing.T) {
	out, err := bdocCommit(p8xBondDocWithOpen(1e308), p8xBondPlan(1e308, math.Inf(1)), 1)
	if err != nil || out["outcome"] != "conflict" {
		t.Fatalf("got %v %v", out, err)
	}
}

// A settled bond with no stored records has nothing to replay: the plain refusal is returned.
func TestP8xBondCommitSettledWithoutRecordsIsAConflict(t *testing.T) {
	d := bdocEmpty()
	d.bondOrder = []string{"c"}
	d.bonds["c"] = map[string]any{"claimId": "c", "depositor": "d", "amount": 5.0, "status": "released", "records": []any{}}
	plan := bskPlan("open", "released", 5, 5)
	delete(plan, "open")
	out, err := bdocCommit(d, plan, 1)
	if err != nil || out["outcome"] != "conflict" {
		t.Fatalf("got %v %v", out, err)
	}
}

type p8xBondKV struct{}

func (p8xBondKV) Get(string) ([]byte, bool, error)       { return []byte("garbage"), false, nil }
func (p8xBondKV) Update(string, func([]byte) []byte) error { return nil }

// A key the kv reports as absent is an empty document, whatever bytes came back with it.
func TestP8xBondKvReadIgnoresBytesOfAnAbsentKey(t *testing.T) {
	s, err := NewKvBondStore(p8xBondKV{})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.Read(map[string]any{"claimId": "c"})
	if err != nil || snap == nil {
		t.Fatalf("got %v %v", snap, err)
	}
}

func TestP8xBondDepositRefusalReturnsZero(t *testing.T) {
	s, err := NewKvBondStore(NewMemoryAtomicKV())
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.Deposit("", 5); v != 0 || err == nil {
		t.Fatalf("no account: %v %v", v, err)
	}
	if v, err := s.Deposit("a", 0); v != 0 || err == nil {
		t.Fatalf("no amount: %v %v", v, err)
	}
}

func TestP8xBondLedgerNeedsAStore(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	l, err := bskLedger(t, nil, kp)
	bskCode(t, err, "store_missing")
	if l != nil {
		t.Fatal("a ledger without a store was returned")
	}
}

type p8xBondRecStore struct{ queries *[]map[string]any }

func (s p8xBondRecStore) Read(q map[string]any) (map[string]any, error) {
	*s.queries = append(*s.queries, q)
	return map[string]any{}, nil
}
func (s p8xBondRecStore) Deposit(string, float64) (float64, error) { return 0, nil }
func (s p8xBondRecStore) Commit(map[string]any, float64) (map[string]any, error) {
	return nil, nil
}

// The store is asked about a depositor only when there is one.
func TestP8xBondLoadQueriesADepositorOnlyWhenGiven(t *testing.T) {
	var qs []map[string]any
	l := &StoreBondLedger{store: p8xBondRecStore{queries: &qs}, clock: func() float64 { return 1 }}
	if _, _, _, err := l.load("c", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := l.load("c", "d"); err != nil {
		t.Fatal(err)
	}
	if len(qs) != 2 {
		t.Fatalf("queries: %v", qs)
	}
	if _, has := qs[0]["depositor"]; has || qs[0]["claimId"] != "c" {
		t.Fatalf("no depositor: %v", qs[0])
	}
	if qs[1]["depositor"] != "d" {
		t.Fatalf("depositor: %v", qs[1])
	}
}

// Balance entries that are not a two-element list are skipped; well-formed ones are read.
func TestP8xBondLoadSkipsMalformedBalanceEntries(t *testing.T) {
	snap := map[string]any{"balances": []any{[]any{"a"}, "x", []any{"b", 7.0}}}
	l := &StoreBondLedger{store: bskStore{snap: snap}, clock: func() float64 { return 1 }}
	_, view, _, err := l.load("c", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(view.balances) != 1 || view.balances["b"] != 7 {
		t.Fatalf("balances: %v", view.balances)
	}
}

// If re-planning a settled bond as open fails, that failure is returned instead of being papered over by the plain refusal.
func TestP8xBondSettleOfASettledBondSurfacesAReplanFailure(t *testing.T) {
	l := n4zSettleLedger(map[string]any{"claimId": "c", "status": "released", "records": []any{}})
	boom := errors.New("evidence no longer holds")
	plan := func(v BondView, _ float64) (map[string]any, error) {
		if b := v.Bond("c"); b != nil && b["status"] == "open" {
			return nil, boom
		}
		return map[string]any{"record": map[string]any{"k": "v"}}, nil
	}
	got, err := l.settle("c", plan, nil)
	if err != boom || got != nil {
		t.Fatalf("got %v %v", got, err)
	}
}

// A challenge status is never computed on a clock or window that is not a finite number.
func TestP8xBondChallengeStatusRefusesNonFiniteTimes(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	win := func(ms float64) map[string]any {
		return map[string]any{"claimId": "c", "window": map[string]any{"registeredAt": 0.0, "windowMs": ms}}
	}
	for name, snap := range map[string]map[string]any{
		"infinite store time": {"bond": win(10), "highWater": math.Inf(1)},
		"infinite window end": {"bond": win(math.Inf(1)), "highWater": 0.0},
		"not a number window": {"bond": win(math.NaN()), "highWater": 0.0},
	} {
		l, err := bskLedger(t, bskStore{snap: snap}, kp)
		if err != nil {
			t.Fatal(err)
		}
		st, err := l.ChallengeStatus("c")
		if st != nil {
			t.Errorf("%s: a status was reported: %v", name, st)
		}
		bskCode(t, err, "clock_invalid")
	}
}

func TestP8xBondReplayOpenEmptyDigestDoesNotMatchAMissingOne(t *testing.T) {
	l := &StoreBondLedger{}
	empty := ""
	rec := []any{map[string]any{"claimId": "c", "action": "open"}}
	for name, prior := range map[string]map[string]any{
		"window without digest": {"claimId": "c", "depositor": "d", "amount": 5.0, "records": rec, "window": map[string]any{}},
		"no window":             {"claimId": "c", "depositor": "d", "amount": 5.0, "records": rec},
	} {
		got, err := l.replayOpen(prior, "d", 5, &empty)
		if got != nil || err == nil {
			t.Errorf("%s: %v %v", name, got, err)
			continue
		}
		bskCode(t, err, "conflict")
	}
}

// A stored first record that is not an object cannot be replayed: the open is a conflict.
func TestP8xBondReplayOpenNeedsAnObjectRecord(t *testing.T) {
	l := &StoreBondLedger{}
	prior := map[string]any{"claimId": "c", "depositor": "d", "amount": 5.0, "records": []any{"x"}}
	got, err := l.replayOpen(prior, "d", 5, nil)
	if got != nil || err == nil {
		t.Fatalf("got %v %v", got, err)
	}
	bskCode(t, err, "conflict")
}

func TestP8xBondExposureDefaultsToZero(t *testing.T) {
	if got := sblExposure(nil); got != 0 {
		t.Fatalf("nil exposure = %v", got)
	}
	three := 3.0
	if got := sblExposure(&three); got != 3 {
		t.Fatalf("exposure = %v", got)
	}
}
