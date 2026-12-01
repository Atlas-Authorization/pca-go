package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestN4yBondDecodeRefusesEachMalformedBalanceEntry(t *testing.T) {
	for name, bal := range map[string]string{
		"pair too short": `[["a"]]`,
		"account number": `[[1,5]]`,
		"amount string":  `[["a","x"]]`,
		"negative":       `[["a",-1]]`,
	} {
		d, err := bdocDecode([]byte(`{"v":1,"balances":` + bal + `,"bonds":[],"highWater":0}`))
		if d != nil {
			t.Errorf("%s: decoded", name)
		}
		bskCode(t, err, "store_corrupt")
	}
	if d, err := bdocDecode([]byte(`{"v":1,"balances":[["a",0]],"bonds":[],"highWater":0}`)); err != nil || d == nil {
		t.Errorf("a zero balance: %v", err)
	}
}

func TestN4yBondCommitReplayNeedsTheSameRecord(t *testing.T) {
	d := bdocEmpty()
	d.bondOrder = []string{"c"}
	d.bonds["c"] = map[string]any{"claimId": "c", "depositor": "d", "amount": 5.0, "status": "open", "records": []any{map[string]any{"claimId": "c", "amount": 9.0}}}
	out, err := bdocCommit(d, bskPlan("none", "open", 5, 5), 1)
	if err != nil || out["outcome"] != "conflict" {
		t.Fatalf("a different first record is a conflict, not a replay: %v %v", out, err)
	}
	same := bdocEmpty()
	same.bondOrder = []string{"c"}
	same.bonds["c"] = map[string]any{"claimId": "c", "depositor": "d", "amount": 5.0, "status": "open", "records": []any{map[string]any{"claimId": "c"}}}
	out, err = bdocCommit(same, bskPlan("none", "open", 5, 5), 1)
	if err != nil || out["outcome"] != "replayed" {
		t.Fatalf("the same record replays: %v %v", out, err)
	}
}

func TestN4yBondCommitReplaysASettlementWithASingleRecord(t *testing.T) {
	d := bdocEmpty()
	d.bondOrder = []string{"c"}
	d.bonds["c"] = map[string]any{"claimId": "c", "depositor": "d", "amount": 5.0, "status": "released", "records": []any{map[string]any{"claimId": "c"}}}
	out, err := bdocCommit(d, bskPlan("open", "released", 5, 5), 1)
	if err != nil || out["outcome"] != "replayed" {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestN4yBondCommitIgnoresAnUnknownObservationTime(t *testing.T) {
	d := bdocEmpty()
	if _, err := bdocCommit(d, bskPlan("none", "open", 5, 5), math.NaN()); err != nil {
		t.Fatal(err)
	}
	if d.highWater != 0 {
		t.Fatalf("highWater = %v", d.highWater)
	}
	if _, err := bdocCommit(bdocEmpty(), bskPlan("none", "open", 5, 5), 7); err != nil {
		t.Fatal(err)
	}
}

func TestN4yBondSblGuardNamesAnEmptyFailure(t *testing.T) {
	err := sblGuard(errors.New(""))
	bskCode(t, err, "store_unavailable")
	if !strings.Contains(err.Error(), "store failed") {
		t.Fatalf("got %q", err.Error())
	}
}

func TestN4yBondClaimDigestOfNoClaim(t *testing.T) {
	d, err := sblClaimDigest(nil)
	if d != "" || err == nil || err.Error() != "a claim is required" {
		t.Fatalf("got %q %v", d, err)
	}
}

func TestN4yBondKvCommitErrorAndUntouchedKey(t *testing.T) {
	kv := NewMemoryAtomicKV()
	if err := kv.Update(BondDocKey, func([]byte) []byte {
		return []byte(`{"v":1,"balances":[],"bonds":[{"claimId":"c","depositor":"d","amount":5,"status":"open","records":["x"]}],"highWater":0}`)
	}); err != nil {
		t.Fatal(err)
	}
	store, err := NewKvBondStore(kv)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := store.Commit(bskPlan("none", "open", 5, 5), 1); err == nil || out != nil {
		t.Fatalf("a malformed stored record must surface: %v %v", out, err)
	}
	// a conflict leaves the key as it was: an empty store stays empty
	fresh := NewMemoryAtomicKV()
	s2, err := NewKvBondStore(fresh)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s2.Commit(bskPlan("open", "released", 5, 5), 1)
	if err != nil || out["outcome"] != "conflict" {
		t.Fatalf("got %v %v", out, err)
	}
	if _, found, err := fresh.Get(BondDocKey); err != nil || found {
		t.Fatalf("the conflict wrote the key: %v %v", found, err)
	}
	if _, err := s2.Deposit("a", -1); err == nil {
		t.Fatal("a negative deposit was accepted")
	}
}

type n4yBondStore struct {
	out map[string]any
	err error
}

func (s n4yBondStore) Read(map[string]any) (map[string]any, error)        { return nil, nil }
func (s n4yBondStore) Deposit(string, float64) (float64, error)           { return 0, nil }
func (s n4yBondStore) Commit(map[string]any, float64) (map[string]any, error) { return s.out, s.err }

func TestN4yBondSubmitSurfacesStoreFailureAndConflict(t *testing.T) {
	l := &StoreBondLedger{store: n4yBondStore{err: errors.New("down")}}
	if out, err := l.submit(map[string]any{}, 1); out != nil || err == nil {
		t.Fatalf("a failing store: %v %v", out, err)
	}
	l = &StoreBondLedger{store: n4yBondStore{out: map[string]any{"outcome": "conflict", "reason": "why"}}}
	out, err := l.submit(map[string]any{}, 1)
	bskCode(t, err, "conflict")
	if out != nil || !strings.Contains(err.Error(), "why") {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestN4yBondChallengeGateNeedsTheClaim(t *testing.T) {
	l := bsk2Ledger(t)
	claim, pc, g := bsk2Claim(t, "b-slash", 60000)
	if _, err := l.OpenClaim(claim, pc, g.Agent.Public, 10, "dep", nil); err != nil {
		t.Fatal(err)
	}
	_, err := l.SlashBond(SlashParams{ClaimID: "b-slash", Treasury: "t", CompensationAccount: "c"})
	if err == nil || err.Error() != "a claim is required" {
		t.Fatalf("got %v", err)
	}
}

func TestN4yBondOpenClaimRefusesAnUnaffordableBond(t *testing.T) {
	l := bsk2Ledger(t)
	claim, pc, g := bsk2Claim(t, "b-big", 60000)
	if out, err := l.OpenClaim(claim, pc, g.Agent.Public, 5000, "dep", nil); err == nil || out != nil {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestN4yBondLedgerRefusesAnInvalidPlannerOption(t *testing.T) {
	store, err := NewKvBondStore(NewMemoryAtomicKV())
	if err != nil {
		t.Fatal(err)
	}
	neg := int64(-1)
	l, err := NewStoreBondLedger(StoreBondLedgerOptions{BondPlannerOptions: BondPlannerOptions{Guardian: killFixKey("n4y-g"), GuardianEpoch: &neg}, Store: store})
	if l != nil || err == nil {
		t.Fatalf("got %v %v", l, err)
	}
}
