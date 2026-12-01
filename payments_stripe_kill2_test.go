package pca

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestN2wCASAttemptCountIsEight(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	s := &payKillStore{casOK: false}
	if _, err := AuthorizeChargeAtomic(f.mandate, f.charge, f.grant, s, "k", f.decide()); err != nil || s.gets != 8 {
		t.Fatalf("authorize attempts %d: %v", s.gets, err)
	}
	c := &payKillStore{casOK: false}
	if _, err := ApplyHumanCosignAtomic(f.mandate, f.grant, c, 1, false, "k"); err == nil || c.gets != 8 {
		t.Fatalf("cosign attempts %d: %v", c.gets, err)
	}
}

func TestN2wCosignAtomicErrors(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	boom := errors.New("store down")
	if _, err := ApplyHumanCosignAtomic(f.mandate, f.grant, &payKillStore{getErr: boom, casOK: true}, 1, false, "k"); err != boom {
		t.Errorf("get error: %v", err)
	}
	var cse *ChargeStoreError
	bad := &payKillStore{rec: &ChargeBudgetRecord{Budget: nil, Version: 1}, casOK: true}
	if _, err := ApplyHumanCosignAtomic(f.mandate, f.grant, bad, 1, false, "k"); !errors.As(err, &cse) || cse.Msg != "the store returned a malformed budget record" || bad.cas != 0 {
		t.Errorf("malformed record: %v cas=%d", err, bad.cas)
	}
	mism := &payKillStore{casOK: true}
	if b, err := ApplyHumanCosignAtomic(f.mandate, map[string]any{"other": "grant"}, mism, 1, false, "k"); err == nil || b != nil || mism.cas != 0 {
		t.Errorf("grant mismatch: %v %v cas=%d", b, err, mism.cas)
	}
	nb := paySpreadObj(f.mandate)
	delete(nb, "budget")
	nobud := &payKillStore{casOK: true}
	if b, err := ApplyHumanCosignAtomic(nb, f.grant, nobud, 1, false, "k"); err == nil || b != nil || !strings.Contains(err.Error(), "reading 'B'") || nobud.cas != 0 {
		t.Errorf("a mandate without a budget cannot be co-signed: %v %v cas=%d", b, err, nobud.cas)
	}
	if _, err := ApplyHumanCosignAtomic(f.mandate, f.grant, &payKillStore{casErr: boom}, 1, false, "k"); err != boom {
		t.Errorf("cas error: %v", err)
	}
}

// The co-sign is computed from the DURABLE budget, not the mandate's own.
func TestN2wCosignUsesTheStoredBudget(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	pol, _ := f.mandate.(map[string]any)["policy"].(map[string]any)
	own, _ := f.mandate.(map[string]any)["budget"].(map[string]any)
	want := math.Min(payNz(pol["bMax"]), -1000+payNz(pol["rho"]))
	if want == payToNumber(own["B"]) {
		t.Fatalf("fixture precondition: the stored budget must change the outcome (%v)", want)
	}
	b := payKillStoredBudget(f)
	b["B"] = jsNumber(-1000)
	s := &payKillStore{casOK: true, rec: &ChargeBudgetRecord{Budget: b, Version: 7}}
	if _, err := ApplyHumanCosignAtomic(f.mandate, f.grant, s, 1, false, "k"); err != nil {
		t.Fatal(err)
	}
	if got := payToNumber(s.stored["B"]); got != want {
		t.Errorf("co-signed B = %v, want %v", got, want)
	}
	if s.expected == nil || *s.expected != 7 {
		t.Errorf("expected version %v", s.expected)
	}
}

func n2wRail(t *testing.T, f payKillFix, st ChargeBudgetStore, decide ChargeDecider, mcc *string, opts RailAuthorizerOptions) (func(*RailAuthorization) RailVerdict, *RailAuthorization) {
	t.Helper()
	ch, _ := f.charge.(map[string]any)
	merchant, _ := ch["merchant"].(string)
	cur, _ := ch["currency"].(string)
	now, ok := jsNum(ch["now"])
	if !ok {
		now = 1
	}
	opts.Instruments = func(string) (*InstrumentBinding, error) {
		return &InstrumentBinding{Mandate: f.mandate, Grant: f.grant, BudgetKey: "k"}, nil
	}
	opts.Store, opts.Decide = st, decide
	opts.Now = func() int64 { return int64(now) }
	az, err := NewRailAuthorizer(opts)
	if err != nil {
		t.Fatal(err)
	}
	return az, &RailAuthorization{ID: "a1", InstrumentID: "i1", Amount: ch["amount"], Currency: cur, MerchantID: &merchant, MCC: mcc}
}

func TestN2wRailAuthorizerNegativeLatency(t *testing.T) {
	az, err := NewRailAuthorizer(RailAuthorizerOptions{LatencyBudget: -1})
	if err == nil || az != nil || err.Error() != "createRailAuthorizer: latencyBudgetMs must be positive" {
		t.Fatalf("%v %v", az != nil, err)
	}
}

func TestN2wRailAuthorizerApprovesAuto(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	var sawInput string
	decide := func(in map[string]any) (map[string]any, error) {
		raw, _ := json.Marshal(in)
		sawInput = string(raw)
		return f.rec, nil
	}
	az, a := n2wRail(t, f, &payKillStore{casOK: true}, decide, nil, RailAuthorizerOptions{})
	v := az(a)
	if !v.Approved || v.Reasons == nil || len(v.Reasons) != 0 || v.Decision["outcome"] != "auto" {
		t.Fatalf("auto: %+v", v)
	}
	mcc := "n2w-mcc-5999"
	az, a = n2wRail(t, f, &payKillStore{casOK: true}, decide, &mcc, RailAuthorizerOptions{})
	if v := az(a); !v.Approved {
		t.Fatalf("auto with an MCC: %+v", v)
	}
	if !strings.Contains(sawInput, mcc) {
		t.Errorf("the merchant category must reach the decision: %s", sawInput)
	}
}

func TestN2wRailAuthorizerStoreErrorDeclines(t *testing.T) {
	f := payKillFixtures(t)["auto"]
	az, a := n2wRail(t, f, &payKillStore{getErr: errors.New("down")}, f.decide(), nil, RailAuthorizerOptions{})
	v := az(a)
	if v.Approved || !reflect.DeepEqual(v.Reasons, []string{"authorizer_error"}) || v.Decision != nil {
		t.Fatalf("%+v", v)
	}
}

func TestN2wRailAuthorizerVerdictReasons(t *testing.T) {
	fx := payKillFixtures(t)
	seen := 0
	for oc, f := range fx {
		if oc == "auto" {
			continue
		}
		var stepUps []map[string]any
		az, a := n2wRail(t, f, &payKillStore{casOK: true}, f.decide(), nil, RailAuthorizerOptions{
			OnStepUp: func(_ RailAuthorization, d map[string]any) { stepUps = append(stepUps, d) },
		})
		v := az(a)
		if v.Approved || v.Decision == nil {
			t.Fatalf("%s: %+v", oc, v)
		}
		var want []string
		rs, _ := v.Decision["reasons"].([]any)
		for _, r := range rs {
			s, _ := r.(string)
			want = append(want, s)
		}
		switch v.Decision["outcome"] {
		case "step_up":
			want = append([]string{"step_up_required"}, want...)
			if len(stepUps) != 1 {
				t.Errorf("%s: the step-up notifier ran %d times", oc, len(stepUps))
			}
		default:
			if len(want) == 0 {
				want = []string{"denied"}
			}
			if len(stepUps) != 0 {
				t.Errorf("%s: only a step-up notifies", oc)
			}
		}
		if !reflect.DeepEqual(v.Reasons, want) {
			t.Errorf("%s: reasons %q, want %q", oc, v.Reasons, want)
		}
		seen++
		// a panicking notifier does not change the answer
		rl2, au2 := n2wRail(t, f, &payKillStore{casOK: true}, f.decide(), nil, RailAuthorizerOptions{OnStepUp: func(RailAuthorization, map[string]any) { panic("boom") }})
		if v2 := rl2(au2); !reflect.DeepEqual(v2.Reasons, v.Reasons) {
			t.Errorf("%s: a failing notifier changed the verdict: %q", oc, v2.Reasons)
		}
	}
	if seen == 0 {
		t.Fatal("the corpus has no non-auto charge")
	}
}

func TestN2wStripeCardParamsMissingLimitIsUndefined(t *testing.T) {
	p, err := StripeCardParams(map[string]any{"currency": "USD", "categories": []any{}}, map[string]any{}, "ch", nil)
	if err != nil {
		t.Fatal(err)
	}
	if p["spending_controls[spending_limits][0][amount]"] != "undefined" || p["spending_controls[spending_limits][1][amount]"] != "undefined" {
		t.Fatalf("%v", p)
	}
}

func TestN2wVerifyStripeSignatureRefusals(t *testing.T) {
	sig := SignStripePayload("{}", "whsec", jsNumber(1000))
	if !VerifyStripeSignature("{}", sig, "whsec", 1000, 300) {
		t.Fatal("the fixture signature must verify")
	}
	empty := SignStripePayload("{}", "", jsNumber(1000))
	if VerifyStripeSignature("{}", empty, "", 1000, 300) {
		t.Error("an empty secret is refused")
	}
	if VerifyStripeSignature("{}", 5, "whsec", 1000, 300) || VerifyStripeSignature("{}", sig, 5, 1000, 300) {
		t.Error("a non-string header or secret is refused")
	}
	for _, tol := range []float64{0, -1, math.NaN()} {
		if VerifyStripeSignature("{}", sig, "whsec", 1000, tol) {
			t.Errorf("tolerance %v is refused", tol)
		}
	}
}

func n2wStripeEvent() map[string]any {
	return map[string]any{
		"type": "issuing_authorization.request",
		"data": map[string]any{"object": map[string]any{
			"id":               "iauth_1",
			"card":             map[string]any{"id": "ic_1"},
			"pending_request":  map[string]any{"amount": json.Number("500"), "currency": "usd"},
			"merchant_data":    map[string]any{"network_id": "m1", "category_code": "5411"},
		}},
	}
}

func TestN2wStripeAuthorizationFromEventRequiredParts(t *testing.T) {
	got := StripeAuthorizationFromEvent(n2wStripeEvent())
	if got["id"] != "iauth_1" || got["instrumentId"] != "ic_1" || got["currency"] != "usd" || got["merchantId"] != "m1" || got["mcc"] != "5411" {
		t.Fatalf("%v", got)
	}
	obj := func(e map[string]any) map[string]any { return e["data"].(map[string]any)["object"].(map[string]any) }
	cases := map[string]func(e map[string]any){
		"no id":           func(e map[string]any) { delete(obj(e), "id") },
		"no card id":      func(e map[string]any) { obj(e)["card"] = map[string]any{} },
		"no card":         func(e map[string]any) { delete(obj(e), "card") },
		"no pending":      func(e map[string]any) { delete(obj(e), "pending_request") },
		"no object":       func(e map[string]any) { e["data"] = map[string]any{} },
		"non-numeric amt": func(e map[string]any) { obj(e)["pending_request"] = map[string]any{"amount": "x", "currency": "usd"} },
		"no currency":     func(e map[string]any) { obj(e)["pending_request"] = map[string]any{"amount": json.Number("5")} },
	}
	for name, mut := range cases {
		e := n2wStripeEvent()
		mut(e)
		if r := StripeAuthorizationFromEvent(e); r != nil {
			t.Errorf("%s: %v", name, r)
		}
	}
}

func TestN2wStripeWebhookVersionAndBadJSON(t *testing.T) {
	const secret = "whsec_n2w"
	var seen map[string]any
	h := NewStripeIssuingWebhook(StripeWebhookOptions{
		Secret: secret, StripeVersion: "2020-01-01", NowSec: func() float64 { return 1000 },
		Authorize: func(a map[string]any) RailVerdict { seen = a; return RailVerdict{Approved: true} },
	})
	body, err := json.Marshal(n2wStripeEvent())
	if err != nil {
		t.Fatal(err)
	}
	r := h(string(body), SignStripePayload(string(body), secret, jsNumber(1000)))
	if r.Status != 200 || r.Body != `{"approved":true}` || r.Headers["Stripe-Version"] != "2020-01-01" || seen["id"] != "iauth_1" {
		t.Fatalf("%+v %v", r, seen)
	}
	// a raw control character inside a string is not JSON, though the lenient fixture parser would read it
	bad := "{\"type\":\"x\",\"a\":\"\n\"}"
	r = h(bad, SignStripePayload(bad, secret, jsNumber(1000)))
	if r.Status != 400 || r.Body != `{"error":"bad_json"}` {
		t.Fatalf("bad json: %+v", r)
	}
	d := NewStripeIssuingWebhook(StripeWebhookOptions{Secret: secret, NowSec: func() float64 { return 1000 }})
	if r := d("{}", "nope"); r.Headers["Stripe-Version"] != StripeAPIVersion {
		t.Fatalf("default version: %+v", r)
	}
}
