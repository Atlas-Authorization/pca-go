package pca

import (
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"
)

// A stored record's version must be a safe integer: the bounds themselves are accepted, one past either is a malformed record.
func TestP4xStripeRecordVersionBounds(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	const edge = int64(maxSafeInt)
	for _, v := range []int64{edge, -edge} {
		s := &payKillStore{rec: &ChargeBudgetRecord{Budget: payKillStoredBudget(f), Version: v}, casOK: true}
		d, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, s, "k", f.decide())
		if err != nil || d["outcome"] != "auto" || s.expected == nil || *s.expected != v {
			t.Errorf("version %d: %v %v", v, d, err)
		}
		c := &payKillStore{rec: &ChargeBudgetRecord{Budget: payKillStoredBudget(f), Version: v}, casOK: true}
		if _, err := ApplyHumanCosignAtomic(f.mandate, f.grant, c, 1, false, "k"); err != nil || c.expected == nil || *c.expected != v {
			t.Errorf("cosign version %d: %v", v, err)
		}
	}
	for _, v := range []int64{edge + 1, -edge - 1} {
		s := &payKillStore{rec: &ChargeBudgetRecord{Budget: payKillStoredBudget(f), Version: v}, casOK: true}
		var cse *ChargeStoreError
		if _, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, s, "k", f.decide()); !errors.As(err, &cse) || s.cas != 0 {
			t.Errorf("version %d must be malformed: %v cas=%d", v, err, s.cas)
		}
	}
}

func TestP4xRailAuthorizerCurrencyMissing(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	called := false
	decide := func(map[string]any) (map[string]any, error) { called = true; return f.rec, nil }
	az, a := n2wRail(t, f, &payKillStore{casOK: true}, decide, nil, RailAuthorizerOptions{})
	if v := az(a); !v.Approved || !called {
		t.Fatalf("precondition: the fixture authorization must be approved: %+v", v)
	}
	called = false
	a.Currency = ""
	v := az(a)
	if v.Approved || !reflect.DeepEqual(v.Reasons, []string{"currency_missing"}) || v.Decision != nil || called {
		t.Fatalf("%+v called=%t", v, called)
	}
}

// A panic inside the decision path is a decline, never a crash.
func TestP4xRailAuthorizerPanicDeclines(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	_, a := n2wRail(t, f, &payKillStore{casOK: true}, f.decide(), nil, RailAuthorizerOptions{})
	az, err := NewRailAuthorizer(RailAuthorizerOptions{Instruments: func(string) (*InstrumentBinding, error) { panic("boom") }})
	if err != nil {
		t.Fatal(err)
	}
	if v := az(a); v.Approved || !reflect.DeepEqual(v.Reasons, []string{"authorizer_error"}) {
		t.Fatalf("%+v", v)
	}
}

// A configured latency budget replaces the 1500 ms default: a decision that never finishes is declined at the configured budget.
func TestP4xRailAuthorizerConfiguredLatencyBudget(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	release := make(chan struct{})
	defer close(release)
	decide := func(map[string]any) (map[string]any, error) { <-release; return f.rec, nil }
	az, a := n2wRail(t, f, &payKillStore{casOK: true}, decide, nil, RailAuthorizerOptions{LatencyBudget: 10 * time.Millisecond})
	start := time.Now()
	v := az(a)
	if el := time.Since(start); el > 1200*time.Millisecond {
		t.Errorf("declined after %v, the budget is 10ms", el)
	}
	if v.Approved || !reflect.DeepEqual(v.Reasons, []string{"latency_budget_exceeded"}) {
		t.Fatalf("%+v", v)
	}
}

// The timestamp is at most 12 digits, and the header must carry one.
func TestP4xVerifyStripeSignatureTimestampShape(t *testing.T) {
	const secret = "whsec"
	ok12 := SignStripePayload("{}", secret, "123456789012")
	if !VerifyStripeSignature("{}", ok12, secret, 123456789012, 300) {
		t.Fatal("precondition: a 12-digit timestamp verifies")
	}
	long := SignStripePayload("{}", secret, "1234567890123")
	if VerifyStripeSignature("{}", long, secret, 1234567890123, 300) {
		t.Error("a 13-digit timestamp is refused")
	}
	noT := "v1=" + hex.EncodeToString(payHMAC(secret, ".{}"))
	if VerifyStripeSignature("{}", noT, secret, 0, 300) {
		t.Error("a header without t is refused")
	}
}

func TestP4xRailAuthorizationFromStripe(t *testing.T) {
	if RailAuthorizationFromStripe(nil) != nil {
		t.Fatal("nil in, nil out")
	}
	r := RailAuthorizationFromStripe(map[string]any{"id": "a1", "instrumentId": "i1", "amount": jsNumber(5), "currency": "usd", "merchantId": "m1", "mcc": "5411"})
	if r == nil || r.ID != "a1" || r.InstrumentID != "i1" || r.Currency != "usd" || r.Amount != jsNumber(5) ||
		r.MerchantID == nil || *r.MerchantID != "m1" || r.MCC == nil || *r.MCC != "5411" {
		t.Fatalf("%+v", r)
	}
	bare := RailAuthorizationFromStripe(map[string]any{"id": "a2"})
	if bare == nil || bare.ID != "a2" || bare.MerchantID != nil || bare.MCC != nil {
		t.Fatalf("absent merchant and category stay nil: %+v", bare)
	}
}

// An explicit tolerance replaces the 300 s default.
func TestP4xStripeWebhookToleranceOption(t *testing.T) {
	const secret = "whsec_p4x"
	sig := SignStripePayload("{}", secret, jsNumber(1000))
	wide, narrow := 1000.0, 10.0
	for _, c := range []struct {
		tol    *float64
		status int
	}{{&wide, 200}, {&narrow, 400}, {nil, 400}} {
		h := NewStripeIssuingWebhook(StripeWebhookOptions{Secret: secret, NowSec: func() float64 { return 1500 }, ToleranceSec: c.tol})
		if r := h("{}", sig); r.Status != c.status {
			t.Errorf("tolerance %v: status %d, want %d", c.tol, r.Status, c.status)
		}
	}
}
