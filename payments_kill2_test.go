package pca

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

// payKill2Base is the first accepted mandate input of the reference corpus.
func payKill2Base(t *testing.T) map[string]any {
	t.Helper()
	var base map[string]any
	baseEachOrdered(t, "ref-payments.json.gz", func(c *baseCase) {
		if c.Fn != "buildPaymentMandate" || base != nil {
			return
		}
		if o, ok := c.Out.(map[string]any); !ok || o["$throws"] != nil {
			return
		}
		base, _ = payRevive(c.Args).([]any)[0].(map[string]any)
	})
	if base == nil {
		t.Fatal("the corpus has no accepted mandate input")
	}
	return base
}

func payKill2Mandate(t *testing.T, over map[string]any) map[string]any {
	t.Helper()
	in := paySpreadObj(payKill2Base(t))
	for k, v := range over {
		in[k] = v
	}
	m, err := BuildPaymentMandate(in)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func payKill2NotMismatch(t *testing.T, name string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: want an error", name)
		return
	}
	var ce *CodedError
	if errors.As(err, &ce) && ce.Code == "mandate_terms_mismatch" {
		t.Errorf("%s: the canonicalization error must surface, not a terms mismatch: %v", name, err)
	}
}

func TestPayKill2Helpers(t *testing.T) {
	if _, err := payMust(nil, "a"); err == nil {
		t.Error("payMust of a nullish receiver errors")
	}
	if _, err := payMust(map[string]any{"a": nil}, "a", "b"); err == nil {
		t.Error("payMust errors on the second key")
	}
	if got, err := payMust(map[string]any{"a": map[string]any{"b": jsNumber(1)}}, "a", "b"); err != nil || got != jsNumber(1) {
		t.Errorf("%v %v", got, err)
	}
	if payStrictEq(payU, nil) || payStrictEq(payU, jsNumber(1)) || !payStrictEq(payU, payU) {
		t.Error("undefined equals only undefined")
	}
}

func TestPayKill2MandateParts(t *testing.T) {
	if _, err := MandatePredicates(nil); err == nil {
		t.Error("MandatePredicates(nil)")
	}
	if _, err := MandateCaveats(nil); err == nil {
		t.Error("MandateCaveats(nil)")
	}
	cv, err := MandateCaveats(map[string]any{"periodStart": jsNumber(0)})
	if err != nil || len(cv) != 1 {
		t.Errorf("a zero period start adds no not_before caveat: %v %v", cv, err)
	}
	if _, err := AutoSpendBound(nil); err == nil {
		t.Error("AutoSpendBound(nil)")
	}
	if _, err := AutoSpendBound(map[string]any{"policy": nil}); err == nil {
		t.Error("AutoSpendBound with a null policy")
	}
}

func TestPayKill2BuildMandateDetails(t *testing.T) {
	in := paySpreadObj(payKill2Base(t))
	delete(in, "now")
	m, err := BuildPaymentMandate(in)
	if err != nil {
		t.Fatal(err)
	}
	if tau := m["budget"].(map[string]any)["tau"]; !payFinite(tau) {
		t.Errorf("an absent now defaults to the wall clock: %v", tau)
	}
	in["principalSecret"] = make([]byte, 5)
	if _, err := BuildPaymentMandate(in); err == nil {
		t.Error("a short seed is refused")
	}
}

func TestPayKill2ChargeParamsErrors(t *testing.T) {
	if _, err := ChargeParams(nil, nil); err == nil {
		t.Error("a null charge")
	}
	// the charge omits its currency, the mandate is null
	ch := map[string]any{"merchant": "m", "amount": jsNumber(1)}
	if _, err := ChargeParams(nil, ch); err == nil {
		t.Error("no currency anywhere")
	}
	if _, err := ChargeActionContext(nil, nil); err == nil {
		t.Error("ChargeActionContext with a null charge")
	}
	if _, err := ChargeActionContext(nil, ch); err == nil {
		t.Error("ChargeActionContext without a currency")
	}
	if _, err := ChargePlanNode(nil, ch, "n"); err == nil {
		t.Error("ChargePlanNode without a currency")
	}
}

func TestPayKill2BindHashErrors(t *testing.T) {
	if _, err := payBind(map[string]any{}, map[string]any{"a": jsNumber(1)}); err == nil {
		t.Error("a mandate without a grant cannot be hashed")
	}
	if _, err := payBind(map[string]any{"grant": map[string]any{"x": jsNumber(1)}}, map[string]any{"x": math.NaN()}); err == nil {
		t.Error("an unhashable verified grant")
	}
	m := payKill2Mandate(t, nil)
	g := m["grant"]
	// caveats, predicates and the policy that cannot be canonicalized surface as such, not as a terms mismatch
	for _, c := range []struct{ name, in, key string }{
		{"caveats", "terms", "periodEnd"}, {"predicates", "terms", "perTransactionCap"}, {"policy", "policy", "kappa"},
	} {
		m2 := paySpreadObj(m)
		sub := paySpreadObj(m[c.in])
		sub[c.key] = math.NaN()
		m2[c.in] = sub
		_, err := payBind(m2, g)
		payKill2NotMismatch(t, c.name, err)
	}
	// terms without a categories list: the predicate builder cannot read its length
	m3 := paySpreadObj(m)
	m3["terms"] = map[string]any{"merchants": []any{"m"}}
	if _, err := payBind(m3, g); err == nil || strings.Contains(err.Error(), "not the ones signed") {
		t.Errorf("%v", err)
	}
}

func TestPayKill2DecideInput(t *testing.T) {
	m := payKill2Mandate(t, map[string]any{"perTransactionCap": jsNumber(1), "autoApproveThreshold": jsNumber(1), "cumulativeCap": jsNumber(100)})
	g := m["grant"]
	if _, err := ChargeDecideInput(m, nil, jsNumber(1), g); err == nil {
		t.Error("a null charge")
	}
	// the blast radius is amount / cap when the cap is positive, even when the cap is 1
	ch := map[string]any{"merchant": "m", "currency": m["terms"].(map[string]any)["currency"], "amount": jsNumber(0)}
	in, err := ChargeDecideInput(m, ch, jsNumber(1), g)
	if err != nil {
		t.Fatal(err)
	}
	if b := in["risk"].(map[string]any)["blastRadius"]; fmt.Sprint(b) != "0" {
		t.Errorf("blast radius %v", b)
	}
	// an absent amount is infinite, not zero
	delete(ch, "amount")
	in, err = ChargeDecideInput(m, ch, jsNumber(1), g)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := in["risk"].(map[string]any)["blastRadius"].(float64); !math.IsInf(b, 1) {
		t.Errorf("blast radius %v", in["risk"].(map[string]any)["blastRadius"])
	}
}

func TestPayKill2AuthorizeRefusalAndAbsentKeys(t *testing.T) {
	fx := payKillFixtures(t)
	f := fx["auto"]
	for oc, x := range fx {
		if oc != "auto" {
			f = x
			break
		}
	}
	// a refused charge whose raw decision has no reasons list cannot be rewritten
	bad := paySpreadObj(f.charge)
	bad["amount"] = jsNumber(-1)
	rec := paySpreadObj(f.rec)
	delete(rec, "reasons")
	dec := func(map[string]any) (map[string]any, error) { return rec, nil }
	if _, err := AuthorizeCharge(f.mandate, bad, f.grant, dec); err == nil || !strings.Contains(err.Error(), "reasons is not iterable") {
		t.Errorf("%v", err)
	}
	// members the decision does not carry are absent from the result
	rec2 := paySpreadObj(f.rec)
	delete(rec2, "r")
	out, err := AuthorizeCharge(f.mandate, f.charge, f.grant, func(map[string]any) (map[string]any, error) { return rec2, nil })
	if err != nil {
		t.Fatal(err)
	}
	if v, has := out["r"]; has {
		t.Errorf("r must be absent, got %v", v)
	}
}

func TestPayKill2ChargeToPCActn(t *testing.T) {
	m := payKill2Mandate(t, nil)
	seed := make([]byte, 32)
	seed[0] = 7
	ch := map[string]any{"merchant": "m", "currency": m["terms"].(map[string]any)["currency"], "amount": jsNumber(1000000000)}
	opts := func() map[string]any {
		return map[string]any{"signerSecret": seed, "counter": jsNumber(1), "now": jsNumber(1000), "aud": "x"}
	}
	// no nodeId, or a null one: derived from the merchant and the counter
	for _, withNull := range []bool{false, true} {
		o := opts()
		if withNull {
			o["nodeId"] = nil
		}
		res, err := ChargeToPCActn(m, ch, o)
		if err != nil {
			t.Fatalf("null=%v: %v", withNull, err)
		}
		if id := res["node"].(map[string]any)["id"]; id != "charge:m:1" {
			t.Errorf("node id %v", id)
		}
		// an amount far above the cap clamps the claimed risk to 1
		rc, _ := res["pcactn"].(map[string]any)["risk_claim"].(map[string]any)
		if fmt.Sprint(rc["r"]) != "1" {
			t.Errorf("risk claim r = %v", rc["r"])
		}
	}
	o := opts()
	o["nodeId"] = jsNumber(5)
	if _, err := ChargeToPCActn(m, ch, o); err == nil || !strings.Contains(err.Error(), "nodeId must be a string") {
		t.Errorf("%v", err)
	}
	m2 := paySpreadObj(m)
	m2["grant"] = "not a grant"
	if _, err := ChargeToPCActn(m2, ch, opts()); err == nil || !strings.Contains(err.Error(), "carries no grant") {
		t.Errorf("%v", err)
	}
}

func TestPayKill2SharedTokenLimits(t *testing.T) {
	mk := func(cur any, pe any) map[string]any {
		terms := map[string]any{"autoApproveThreshold": jsNumber(10), "currency": cur}
		if pe != nil {
			terms["periodEnd"] = pe
		}
		return map[string]any{"terms": terms, "budget": map[string]any{"B": jsNumber(100)}}
	}
	if _, err := SharedPaymentTokenLimits(mk(jsNumber(5), nil), jsNumber(1)); err == nil || !strings.Contains(err.Error(), "toLowerCase") {
		t.Errorf("%v", err)
	}
	out, err := SharedPaymentTokenLimits(mk("USD", nil), jsNumber(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out["expires_at"]; has || out["currency"] != "usd" {
		t.Errorf("no period end, no expiry: %v", out)
	}
	out, err = SharedPaymentTokenLimits(mk("USD", jsNumber(5000)), jsNumber(1))
	if err != nil || fmt.Sprint(out["expires_at"]) != "5" {
		t.Errorf("%v %v", out, err)
	}
}

func TestPayKill2ReconcileNullReceivers(t *testing.T) {
	ok := map[string]any{"id": "a", "currency": "usd"}
	if _, err := ReconcileSettlement(ok, nil); err == nil {
		t.Error("a null settlement")
	}
	if _, err := ReconcileSettlement(nil, ok); err == nil {
		t.Error("a null approval")
	}
}
