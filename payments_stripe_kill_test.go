package pca

import (
	"errors"
	"math"
	"reflect"
	"testing"
)

type payKillFix struct {
	mandate, charge, grant any
	rec                    map[string]any
}

// payKillFixtures reuses the first recorded charge of each outcome from the reference corpus as a mandate, charge, verified grant and
// the decision a decider returns for them.
func payKillFixtures(t *testing.T) map[string]payKillFix {
	t.Helper()
	out := map[string]payKillFix{}
	baseEachOrdered(t, "ref-payments.json.gz", func(c *baseCase) {
		if c.Fn != "authorizeCharge" {
			return
		}
		o, _ := c.Out.(map[string]any)
		oc, _ := o["outcome"].(string)
		if _, have := out[oc]; oc == "" || have {
			return
		}
		a := payRevive(c.Args).([]any)
		rec, _ := vecArg(a, 3).(map[string]any)
		out[oc] = payKillFix{vecArg(a, 0), vecArg(a, 1), vecArg(a, 2), rec}
	})
	if _, ok := out["auto"]; !ok {
		t.Fatal("the corpus has no auto charge")
	}
	return out
}

func (f payKillFix) decide() ChargeDecider {
	return func(map[string]any) (map[string]any, error) { return f.rec, nil }
}

type payKillStore struct {
	rec            *ChargeBudgetRecord
	getErr, casErr error
	casOK          bool
	gets, cas      int
	keys           []string
	expected       *int64
	stored         map[string]any
}

func (s *payKillStore) Get(key string) (*ChargeBudgetRecord, error) {
	s.gets++
	s.keys = append(s.keys, key)
	return s.rec, s.getErr
}

func (s *payKillStore) CompareAndSet(key string, expected *int64, b map[string]any) (bool, error) {
	s.cas++
	s.expected, s.stored = expected, b
	return s.casOK, s.casErr
}

func payKillStoredBudget(f payKillFix) map[string]any {
	b := paySpreadObj(f.mandate.(map[string]any)["budget"])
	b["kv"] = "stored"
	return b
}

func TestPayKillAtomicStoreAndKey(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	var cse *ChargeStoreError
	if _, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, nil, "k", f.decide()); !errors.As(err, &cse) {
		t.Errorf("authorize without a store: %v", err)
	}
	if _, err := ApplyHumanCosignAtomic(f.mandate, f.grant, nil, 1, false, "k"); !errors.As(err, &cse) {
		t.Errorf("cosign without a store: %v", err)
	}
	// an explicit key is used as is; "" is the grant hash
	h, err := payHash(f.grant)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"k1": "k1", "": h} {
		s := &payKillStore{casOK: true}
		if _, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, s, key, f.decide()); err != nil || s.keys[0] != want {
			t.Errorf("authorize key %q: %v %v", key, err, s.keys)
		}
		s = &payKillStore{casOK: true}
		if _, err := ApplyHumanCosignAtomic(f.mandate, f.grant, s, 1, false, key); err != nil || s.keys[0] != want {
			t.Errorf("cosign key %q: %v %v", key, err, s.keys)
		}
	}
	// a grant with no canonical form cannot be hashed into a key
	bad := map[string]any{"x": math.NaN()}
	if d, err := AuthorizeChargeAtomic(f.mandate, f.charge, bad, &payKillStore{casOK: true}, "", f.decide()); err == nil || d != nil {
		t.Errorf("authorize unhashable grant: %v %v", d, err)
	}
	if d, err := ApplyHumanCosignAtomic(f.mandate, bad, &payKillStore{casOK: true}, 1, false, ""); err == nil || d != nil {
		t.Errorf("cosign unhashable grant: %v %v", d, err)
	}
}

func TestPayKillAtomicAuthorize(t *testing.T) {
	fx := payKillFixtures(t)
	f := fx["auto"]
	boom := errors.New("store down")
	if _, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, &payKillStore{getErr: boom}, "k", f.decide()); err != boom {
		t.Errorf("get error: %v", err)
	}
	if _, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, &payKillStore{casErr: boom}, "k", f.decide()); err != boom {
		t.Errorf("cas error: %v", err)
	}
	var cse *ChargeStoreError
	badRec := &payKillStore{rec: &ChargeBudgetRecord{Budget: nil, Version: 1}}
	if _, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, badRec, "k", f.decide()); !errors.As(err, &cse) {
		t.Errorf("malformed record: %v", err)
	}
	// a valid stored record is the budget of the decision, and its version is the expected one
	stored := &payKillStore{rec: &ChargeBudgetRecord{Budget: payKillStoredBudget(f), Version: 5}, casOK: true}
	d, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, stored, "k", f.decide())
	if err != nil || d["outcome"] != "auto" || stored.cas != 1 {
		t.Fatalf("stored record: %v %v", d, err)
	}
	if bb, _ := d["budgetBefore"].(map[string]any); bb["kv"] != "stored" {
		t.Errorf("the stored budget was not the one decided against: %v", d["budgetBefore"])
	}
	if stored.expected == nil || *stored.expected != 5 {
		t.Errorf("expected version %v", stored.expected)
	}
	// no record yet: expected is nil
	fresh := &payKillStore{casOK: true}
	if _, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, fresh, "k", f.decide()); err != nil || fresh.expected != nil {
		t.Errorf("fresh: %v %v", err, fresh.expected)
	}
	// an error from the decision itself is returned
	if d, err := AuthorizeChargeAtomic(f.mandate, f.charge, map[string]any{"other": "grant"}, &payKillStore{casOK: true}, "k", f.decide()); err == nil || d != nil {
		t.Errorf("grant mismatch: %v %v", d, err)
	}
	// anything but auto is returned without touching the store
	for oc, nf := range fx {
		if oc == "auto" {
			continue
		}
		s := &payKillStore{casOK: true}
		d, err := AuthorizeChargeAtomic(nf.mandate, nf.charge, nf.grant, s, "k", nf.decide())
		if err != nil || d["outcome"] != oc || s.cas != 0 {
			t.Errorf("%s: %v %v cas=%d", oc, d, err, s.cas)
		}
	}
}

func TestPayKillAtomicContention(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	s := &payKillStore{casOK: false}
	d, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, s, "k", f.decide())
	if err != nil || s.gets != payMaxCASAttempts {
		t.Fatalf("attempts %d: %v", s.gets, err)
	}
	if d["outcome"] != "deny" || d["t"] != jsNumber(3) || d["cost"] != jsNumber(0) || !reflect.DeepEqual(d["budgetAfter"], d["budgetBefore"]) {
		t.Errorf("deny: %v", d)
	}
	if rs, _ := d["reasons"].([]any); len(rs) == 0 || rs[0] != "budget_store_conflict" {
		t.Errorf("reasons %v", d["reasons"])
	}
	c := &payKillStore{casOK: false}
	var cse *ChargeStoreError
	if _, err := ApplyHumanCosignAtomic(f.mandate, f.grant, c, 1, false, "k"); !errors.As(err, &cse) || c.gets != payMaxCASAttempts {
		t.Errorf("cosign contention: %v attempts %d", err, c.gets)
	}
	ok := &payKillStore{casOK: true, rec: &ChargeBudgetRecord{Budget: payKillStoredBudget(f), Version: 2}}
	if b, err := ApplyHumanCosignAtomic(f.mandate, f.grant, ok, 1, false, "k"); err != nil || b == nil || ok.cas != 1 || ok.expected == nil || *ok.expected != 2 {
		t.Errorf("cosign: %v %v", b, err)
	}
}

func TestPayKillRailAuthorizer(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	ch, _ := f.charge.(map[string]any)
	merchant, _ := ch["merchant"].(string)
	cur, _ := ch["currency"].(string)
	a := &RailAuthorization{ID: "a1", InstrumentID: "i1", Amount: ch["amount"], Currency: cur, MerchantID: &merchant}
	var sawNow any
	called := false
	decide := func(in map[string]any) (map[string]any, error) {
		called = true
		sawNow = in["now"]
		return f.rec, nil
	}
	inst := func(string) (*InstrumentBinding, error) { return &InstrumentBinding{Mandate: f.mandate, Grant: f.grant, BudgetKey: "k"}, nil }
	// a supplied clock is used
	az, err := NewRailAuthorizer(RailAuthorizerOptions{Instruments: inst, Store: &payKillStore{casOK: true}, Decide: decide, Now: func() int64 { return 12345 }})
	if err != nil {
		t.Fatal(err)
	}
	az(a)
	if sawNow != jsNumber(12345) {
		t.Errorf("now = %v", sawNow)
	}
	// no clock: the wall clock is used
	called = false
	az, _ = NewRailAuthorizer(RailAuthorizerOptions{Instruments: inst, Store: &payKillStore{casOK: true}, Decide: decide})
	az(a)
	if !called {
		t.Error("with no clock the authorizer must use the wall clock")
	}
	// an instrument lookup failure is an authorizer error, not an unknown instrument
	az, _ = NewRailAuthorizer(RailAuthorizerOptions{Instruments: func(string) (*InstrumentBinding, error) { return nil, errors.New("down") }})
	if v := az(a); v.Approved || !reflect.DeepEqual(v.Reasons, []string{"authorizer_error"}) {
		t.Errorf("lookup failure: %+v", v)
	}
}

func TestPayKillStripeInputs(t *testing.T) {
	if _, err := StripeCardParams(map[string]any{"categories": []any{}}, map[string]any{}, "ch", nil); err == nil || err.Error() != "limits.currency.toLowerCase is not a function" {
		t.Errorf("missing currency: %v", err)
	}
	sig := SignStripePayload("{}", "whsec", jsNumber(1000))
	if !VerifyStripeSignature("{}", sig, "whsec", 1000, 1) {
		t.Error("a tolerance of exactly 1 second must verify a fresh signature")
	}
	if VerifyStripeSignature("{}", sig, "whsec", 1000, 0) {
		t.Error("a zero tolerance must refuse")
	}
}
