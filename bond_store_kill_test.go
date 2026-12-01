package pca

import (
	"errors"
	"testing"
)

func bskCode(t *testing.T, err error, code string) {
	t.Helper()
	var be *BondStoreError
	if !errors.As(err, &be) || be.Code != code {
		t.Fatalf("want a %s error, got %v", code, err)
	}
}

func TestBondStoreKillDecodeShape(t *testing.T) {
	row := `{"claimId":"c","depositor":"d","amount":5,"status":"open","records":[{}]}`
	for name, doc := range map[string]string{
		"v not a number":   `{"v":"1","balances":[],"bonds":[],"highWater":0}`,
		"v is 2":           `{"v":2,"balances":[],"bonds":[],"highWater":0}`,
		"no balances":      `{"v":1,"bonds":[],"highWater":0}`,
		"no bonds":         `{"v":1,"balances":[],"highWater":0}`,
		"no highWater":     `{"v":1,"balances":[],"bonds":[]}`,
		"row not an object": `{"v":1,"balances":[],"bonds":["x"],"highWater":0}`,
		"row no claimId":   `{"v":1,"balances":[],"bonds":[{"depositor":"d","amount":5,"status":"open","records":[{}]}],"highWater":0}`,
		"row no depositor": `{"v":1,"balances":[],"bonds":[{"claimId":"c","amount":5,"status":"open","records":[{}]}],"highWater":0}`,
		"row no amount":    `{"v":1,"balances":[],"bonds":[{"claimId":"c","depositor":"d","status":"open","records":[{}]}],"highWater":0}`,
		"row bad status":   `{"v":1,"balances":[],"bonds":[{"claimId":"c","depositor":"d","amount":5,"status":"bogus","records":[{}]}],"highWater":0}`,
		"row no records":   `{"v":1,"balances":[],"bonds":[{"claimId":"c","depositor":"d","amount":5,"status":"open"}],"highWater":0}`,
		"row empty records": `{"v":1,"balances":[],"bonds":[{"claimId":"c","depositor":"d","amount":5,"status":"open","records":[]}],"highWater":0}`,
	} {
		d, err := bdocDecode([]byte(doc))
		if d != nil {
			t.Errorf("%s: decoded", name)
		}
		bskCode(t, err, "store_corrupt")
	}
	for _, st := range []string{"open", "released", "slashed"} {
		doc := `{"v":1,"balances":[],"bonds":[{"claimId":"c","depositor":"d","amount":5,"status":"` + st + `","records":[{}]}],"highWater":0}`
		if d, err := bdocDecode([]byte(doc)); err != nil || bdocStatus(d.bonds["c"]) != st {
			t.Errorf("status %s: %v", st, err)
		}
	}
	if _, err := bdocDecode([]byte(`{"v":1,"balances":[],"bonds":[` + row + `],"highWater":0}`)); err != nil {
		t.Fatal(err)
	}
}

func TestBondStoreKillSameSettlementErrors(t *testing.T) {
	rec := func(split any) map[string]any {
		return map[string]any{"claimId": "c", "action": "release", "amount": 5.0, "from": "x", "to": "y", "evidenceDigest": "e", "split": split}
	}
	for _, c := range []struct{ a, b map[string]any }{{nil, rec(nil)}, {rec(nil), nil}} {
		ok, err := SameSettlement(c.a, c.b)
		if ok || err == nil || err.Error() != "sameSettlement: a settlement record is required" {
			t.Fatalf("got %v %v", ok, err)
		}
	}
	if ok, err := SameSettlement(rec(make(chan int)), rec(nil)); ok || err == nil {
		t.Fatalf("an unhashable split on the left: %v %v", ok, err)
	}
	if ok, err := SameSettlement(rec(nil), rec(make(chan int))); ok || err == nil {
		t.Fatalf("an unhashable split on the right: %v %v", ok, err)
	}
	if ok, err := SameSettlement(rec(nil), rec(nil)); !ok || err != nil {
		t.Fatalf("equal records: %v %v", ok, err)
	}
}

func TestBondStoreKillSameWindow(t *testing.T) {
	if bdocSameWindow(nil, map[string]any{}) || bdocSameWindow(map[string]any{}, nil) || !bdocSameWindow(nil, nil) {
		t.Fatal("a missing window equals only a missing window")
	}
}

func bskPlan(expect, next string, openAmount, maxAmount float64) map[string]any {
	return map[string]any{"claimId": "c", "expect": expect, "next": next, "record": map[string]any{"claimId": "c"},
		"open": map[string]any{"depositor": "d", "amount": openAmount, "maxOpenClaims": 1.0, "maxOpenAmount": maxAmount}}
}

func TestBondStoreKillCommitBoundariesAndMalformedRecords(t *testing.T) {
	// an open that lands exactly on the aggregate cap is within it
	out, err := bdocCommit(bdocEmpty(), bskPlan("none", "open", 5, 5), 1)
	if err != nil || out["outcome"] != "committed" {
		t.Fatalf("got %v %v", out, err)
	}
	// a stored first record that is not an object makes the replay comparison fail, and that error is returned
	d := bdocEmpty()
	d.bondOrder = []string{"c"}
	d.bonds["c"] = map[string]any{"claimId": "c", "depositor": "d", "amount": 5.0, "status": "open", "records": []any{"x"}}
	if out, err := bdocCommit(d, bskPlan("none", "open", 5, 5), 1); out != nil || err == nil {
		t.Fatalf("open replay: %v %v", out, err)
	}
	// same for a settlement already applied
	d.bonds["c"]["status"] = "released"
	plan := bskPlan("open", "released", 5, 5)
	if out, err := bdocCommit(d, plan, 1); out != nil || err == nil {
		t.Fatalf("settle replay: %v %v", out, err)
	}
}

type bskKV struct{ getErr error }

func (k bskKV) Get(string) ([]byte, bool, error)       { return nil, false, k.getErr }
func (k bskKV) Update(string, func([]byte) []byte) error { return nil }

func TestBondStoreKillKvStore(t *testing.T) {
	s, err := NewKvBondStore(nil)
	if s != nil {
		t.Fatal("a store needs a kv")
	}
	bskCode(t, err, "store_missing")

	boom := errors.New("boom")
	failing, err := NewKvBondStore(bskKV{getErr: boom})
	if err != nil {
		t.Fatal(err)
	}
	if snap, err := failing.Read(map[string]any{"claimId": "c"}); snap != nil || err != boom {
		t.Fatalf("a failing kv fails the read: %v %v", snap, err)
	}

	kv := NewMemoryAtomicKV()
	if err := kv.Update(BondDocKey, func([]byte) []byte { return []byte("garbage") }); err != nil {
		t.Fatal(err)
	}
	store, err := NewKvBondStore(kv)
	if err != nil {
		t.Fatal(err)
	}
	out, err := store.Commit(bskPlan("none", "open", 5, 5), 1)
	if out != nil {
		t.Fatalf("got %v", out)
	}
	bskCode(t, err, "store_corrupt")
}

type bskStore struct{ snap map[string]any }

func (s bskStore) Read(map[string]any) (map[string]any, error)        { return s.snap, nil }
func (s bskStore) Deposit(string, float64) (float64, error)           { return 0, nil }
func (s bskStore) Commit(map[string]any, float64) (map[string]any, error) { return nil, nil }

func bskLedger(t *testing.T, store BondStore, guardian *KeyPair) (*StoreBondLedger, error) {
	t.Helper()
	return NewStoreBondLedger(StoreBondLedgerOptions{BondPlannerOptions: BondPlannerOptions{Guardian: guardian}, Store: store})
}

func TestBondStoreKillLedgerConstruction(t *testing.T) {
	store, err := NewKvBondStore(NewMemoryAtomicKV())
	if err != nil {
		t.Fatal(err)
	}
	_, err = bskLedger(t, store, nil)
	bskCode(t, err, "guardian_key_missing")
	_, err = bskLedger(t, store, &KeyPair{})
	bskCode(t, err, "guardian_key_missing")

	seed := make([]byte, 32)
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	l, err := bskLedger(t, store, kp)
	if err != nil {
		t.Fatal(err)
	}
	// no clock was given: the wall clock stands in, so an unknown claim is simply unregistered
	_, err = l.ChallengeStatus("nope")
	bskCode(t, err, "unregistered")
}

func TestBondStoreKillViewBondIsKeyedByClaim(t *testing.T) {
	v := sblView{bond: map[string]any{"claimId": "a"}}
	if v.Bond("b") != nil || v.Bond("a") == nil {
		t.Fatal("a view answers only its own claim")
	}
}

func TestBondStoreKillBalanceOfToleratesShortSnapshots(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, snap := range map[string]map[string]any{
		"empty list":  {"balances": []any{}},
		"short pair":  {"balances": []any{[]any{"a"}}},
		"no balances": {},
	} {
		l, err := bskLedger(t, bskStore{snap: snap}, kp)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := l.BalanceOf("a"); err != nil || b != 0 {
			t.Errorf("%s: %v %v", name, b, err)
		}
	}
	l, err := bskLedger(t, bskStore{snap: map[string]any{"balances": []any{[]any{"a", 7.0}}}}, kp)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := l.BalanceOf("a"); err != nil || b != 7 {
		t.Fatalf("got %v %v", b, err)
	}
}

func TestBondStoreKillReplayOpenDigests(t *testing.T) {
	l := &StoreBondLedger{}
	first := map[string]any{"claimId": "c", "action": "open"}
	prior := func(window map[string]any) map[string]any {
		p := map[string]any{"claimId": "c", "depositor": "d", "amount": 5.0, "records": []any{first}}
		if window != nil {
			p["window"] = window
		}
		return p
	}
	dg := "digest"
	other := "other"
	for name, c := range map[string]struct {
		prior  map[string]any
		digest *string
		same   bool
	}{
		"no digest either side":   {prior(nil), nil, true},
		"no digest, window has":   {prior(map[string]any{"claimDigest": dg}), nil, false},
		"digest, window has none": {prior(map[string]any{}), &dg, false},
		"digest, no window":       {prior(nil), &dg, false},
		"same digest":             {prior(map[string]any{"claimDigest": dg}), &dg, true},
		"other digest":            {prior(map[string]any{"claimDigest": dg}), &other, false},
	} {
		got, err := l.replayOpen(c.prior, "d", 5, c.digest)
		if c.same {
			if err != nil || got == nil || got["action"] != "open" {
				t.Errorf("%s: %v %v", name, got, err)
			}
			continue
		}
		if got != nil || err == nil {
			t.Errorf("%s: %v %v", name, got, err)
			continue
		}
		bskCode(t, err, "conflict")
	}
}
