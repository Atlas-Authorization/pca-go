package pca

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

func n1wErrHas(t *testing.T, name string, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Errorf("%s: %v, want an error containing %q", name, err, sub)
	}
}

func n1wTerms(m map[string]any) map[string]any { return m["terms"].(map[string]any) }

func n1wCharge(m map[string]any, amount any) map[string]any {
	return map[string]any{"merchant": n1wTerms(m)["merchants"].([]any)[0], "currency": n1wTerms(m)["currency"], "amount": amount}
}

func TestN1wPayLengthAndNz(t *testing.T) {
	if n, err := payLength(map[string]any{"length": jsNumber(5)}); err != nil || n != 5 {
		t.Errorf("an object's length member: %v %v", n, err)
	}
	if n, err := payLength(map[string]any{}); err != nil || !math.IsNaN(n) {
		t.Errorf("an object without length: %v %v", n, err)
	}
	if payNz(payU) != 0 || payNz(jsNumber(-5)) != 0 || payNz(jsNumber(7)) != 7 {
		t.Error("payNz keeps only positive finite numbers")
	}
	xs := []any{"1", jsNumber(1)}
	paySortJS(xs)
	if xs[0] != "1" {
		t.Errorf("a stable sort keeps equal keys in order: %v", xs)
	}
}

func TestN1wValidateAutoApproveThreshold(t *testing.T) {
	for name, y := range map[string]any{"NaN": math.NaN(), "negative": jsNumber(-1), "above the cap": jsNumber(1e12)} {
		in := paySpreadObj(payKill2Base(t))
		in["autoApproveThreshold"] = y
		_, err := BuildPaymentMandate(in)
		n1wErrHas(t, name, err, "autoApproveThreshold (Y) must satisfy 0")
	}
}

func TestN1wMandateCaveatsAndPeriodStart(t *testing.T) {
	cv, err := MandateCaveats(map[string]any{"periodStart": jsNumber(1)})
	if err != nil || len(cv) != 2 || cv[0].(map[string]any)["type"] != "not_before" {
		t.Errorf("a period start of 1 is a not_before caveat: %v %v", cv, err)
	}
	in := paySpreadObj(payKill2Base(t))
	in["now"], in["periodStart"] = jsNumber(5000000), jsNumber(4000000)
	m, err := BuildPaymentMandate(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := n1wTerms(m)["periodStart"]; !jsStrictEq(got, jsNumber(4000000)) {
		t.Errorf("a given period start is kept: %v", got)
	}
}

func TestN1wChargeDecisionErrors(t *testing.T) {
	m := payKill2Mandate(t, nil)
	g := m["grant"]
	_, err := ChargeDecideInput(m, nil, jsNumber(1), g)
	n1wErrHas(t, "null charge", err, "reading 'amount'")
	ch := n1wCharge(m, jsNumber(1))
	_, err = AuthorizeCharge(map[string]any{}, ch, g, nil)
	if err == nil {
		t.Error("an unbound mandate is refused")
	}
	_, err = AuthorizeCharge(m, nil, g, nil)
	n1wErrHas(t, "null charge", err, "reading 'now'")
	_, err = AuthorizeCharge(m, ch, g, func(map[string]any) (map[string]any, error) { return nil, errors.New("decider boom") })
	n1wErrHas(t, "decider fault", err, "decider boom")
	_, err = AuthorizeCharge(m, ch, g, func(map[string]any) (map[string]any, error) { return nil, nil })
	n1wErrHas(t, "no decision", err, "the decider returned no decision")
}

func n1wAutoDecision(m map[string]any) map[string]any {
	return map[string]any{"admit": true, "releaseGuardianShare": true, "r": jsNumber(0.123), "requiredThreshold": map[string]any{"t": jsNumber(1)},
		"budget": m["budget"], "reasons": []any{}}
}

func TestN1wAuthorizeChargeDetails(t *testing.T) {
	m := payKill2Mandate(t, nil)
	g := m["grant"]
	dec := n1wAutoDecision(m)
	out, err := AuthorizeCharge(m, n1wCharge(m, jsNumber(100)), g, func(map[string]any) (map[string]any, error) { return dec, nil })
	if err != nil || out["outcome"] != "auto" {
		t.Fatalf("%v %v", out, err)
	}
	if out["cost"] != jsNumber(100) {
		t.Errorf("an exact charge costs its amount: %v", out["cost"])
	}
	before := jsF(out["budgetBefore"].(map[string]any)["B"])
	if got := out["budgetAfter"].(map[string]any)["B"]; got != payNum(before-100) {
		t.Errorf("budget after: %v", got)
	}

	// no usable now on the charge: the decider sees the wall clock
	var seen any
	ch := n1wCharge(m, jsNumber(100))
	ch["now"] = "soon"
	if _, err := AuthorizeCharge(m, ch, g, func(in map[string]any) (map[string]any, error) { seen = in["now"]; return dec, nil }); err != nil {
		t.Fatal(err)
	}
	if !payFinite(seen) {
		t.Errorf("the decide input must carry a finite now, got %v", seen)
	}

	// a refused amount does not rewrite the decider's own decision
	raw := n1wAutoDecision(m)
	if _, err := AuthorizeCharge(m, n1wCharge(m, jsNumber(-1)), g, func(map[string]any) (map[string]any, error) { return raw, nil }); err != nil {
		t.Fatal(err)
	}
	if raw["admit"] != true || raw["releaseGuardianShare"] != true || len(raw["reasons"].([]any)) != 0 {
		t.Errorf("the decider's decision was mutated: %v", raw)
	}

	// a decision without a threshold cannot be reported
	noT := n1wAutoDecision(m)
	delete(noT, "requiredThreshold")
	_, err = AuthorizeCharge(m, n1wCharge(m, jsNumber(100)), g, func(map[string]any) (map[string]any, error) { return noT, nil })
	n1wErrHas(t, "no threshold", err, "reading 't'")
}

func TestN1wSettleAndCosignErrors(t *testing.T) {
	if _, err := SettleCharge(map[string]any{}, nil); err == nil || !strings.Contains(err.Error(), "reading 'budgetAfter'") {
		t.Errorf("a null decision: %v", err)
	}
	out, err := SettleCharge(map[string]any{"budget": map[string]any{"B": jsNumber(1)}, "k": "v"}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out["budget"]; has || out["k"] != "v" {
		t.Errorf("a decision without budgetAfter clears the budget: %v", out)
	}
	_, err = ApplyHumanCosign(nil, jsNumber(1), map[string]any{})
	n1wErrHas(t, "null mandate", err, "reading 'policy'")
	_, err = ApplyHumanCosign(map[string]any{"policy": nil}, jsNumber(1), map[string]any{})
	n1wErrHas(t, "null policy", err, "reading 'bMax'")
}

func TestN1wChargeToPCActnInputs(t *testing.T) {
	m := payKill2Mandate(t, nil)
	seed := make([]byte, 32)
	seed[0] = 7
	opts := func(extra map[string]any) map[string]any {
		o := map[string]any{"signerSecret": seed, "counter": jsNumber(1), "now": jsNumber(1000), "aud": "x"}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	ch := n1wCharge(m, jsNumber(100))
	_, err := ChargeToPCActn(m, nil, opts(nil))
	n1wErrHas(t, "null charge", err, "reading 'amount'")

	_, err = ChargePlanNode(m, nil, "n")
	n1wErrHas(t, "plan node of a null charge", err, "reading 'merchant'")
	bad := n1wCharge(m, jsNumber(1))
	bad["category"] = killLoneSurrogate
	if _, err := ChargePlanNode(m, bad, "n"); err == nil {
		t.Error("an undigestable charge has no plan node")
	}
	_, err = ChargeToPCActn(m, bad, opts(nil))
	n1wErrHas(t, "undigestable charge", err, "lone surrogate")

	_, err = ChargeToPCActn(nil, ch, opts(map[string]any{"nodeId": "n"}))
	n1wErrHas(t, "no mandate", err, "reading 'terms'")

	for name, chain := range map[string]any{"not a list": "x", "empty": []any{}, "non-capability": []any{"x"}} {
		_, err := ChargeToPCActn(m, ch, opts(map[string]any{"chain": chain}))
		if err == nil || !strings.Contains(err.Error(), "chargeToPCActn: chain must") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if res, err := ChargeToPCActn(m, ch, opts(map[string]any{"chain": []any{m["grant"]}})); err != nil || res["pcactn"] == nil {
		t.Errorf("a one-element chain: %v %v", res, err)
	}
	for name, o := range map[string]map[string]any{"absent now": opts(nil), "null now": opts(map[string]any{"now": nil})} {
		if name == "absent now" {
			delete(o, "now")
		}
		if res, err := ChargeToPCActn(m, ch, o); err != nil || res["pcactn"] == nil {
			t.Errorf("%s: %v %v", name, res, err)
		}
	}
	for name, now := range map[string]any{"fraction": jsNumber(1000.5), "string": "soon"} {
		_, err := ChargeToPCActn(m, ch, opts(map[string]any{"now": now}))
		n1wErrHas(t, name, err, "now must be an epoch-ms integer")
	}
}

func TestN1wSharedTokenAndRailLimits(t *testing.T) {
	m := payKill2Mandate(t, nil)
	if _, err := SharedPaymentTokenLimits(m, nil); err == nil || !strings.Contains(err.Error(), "now must be an epoch-ms time") {
		t.Errorf("no now: %v", err)
	}
	nullTerms := map[string]any{"terms": nil, "budget": map[string]any{"B": jsNumber(100)}}
	if _, err := SharedPaymentTokenLimits(nullTerms, jsNumber(1)); err == nil || !strings.Contains(err.Error(), "reading 'autoApproveThreshold'") {
		t.Errorf("null terms: %v", err)
	}

	cm := payKill2Mandate(t, map[string]any{"categories": []any{"5734", "1111"}})
	now := cm["budget"].(map[string]any)["tau"]
	lim, err := RailLimits(cm, now, map[string]any{"actionTraits": []any{"mcc.c1111", "mcc.c5734"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(lim["categories"]); got != "[1111 5734]" {
		t.Errorf("the intersection is sorted: %v", got)
	}
	_, err = RailLimits(cm, now, map[string]any{"actionTraits": []any{"mcc.c9999"}})
	n1wErrHas(t, "disjoint traits", err, "do not intersect")
	one := payKill2Mandate(t, map[string]any{"categories": []any{"5734"}})
	_, err = RailLimits(one, now, map[string]any{"actionTraits": []any{"mcc.c1111"}})
	n1wErrHas(t, "single disjoint trait", err, "do not intersect")

	// terms with no merchants list cannot be spread
	bare := map[string]any{"terms": map[string]any{"autoApproveThreshold": jsNumber(10), "currency": "USD", "categories": []any{"5734"}},
		"budget": map[string]any{"B": jsNumber(100)}}
	if _, err := RailLimits(bare, jsNumber(1), map[string]any{}); err == nil {
		t.Error("a mandate without a merchant list has no rail limits")
	}
}
