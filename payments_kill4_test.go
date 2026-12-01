package pca

import (
	"math"
	"strings"
	"testing"
)

func TestK12xPayNumKeepsNonFiniteAsFloat(t *testing.T) {
	for _, f := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		if v, ok := payNum(f).(float64); !ok || (!math.IsNaN(f) && v != f) || (math.IsNaN(f) && !math.IsNaN(v)) {
			t.Fatalf("payNum(%v) = %#v", f, payNum(f))
		}
	}
	if _, ok := payNum(1.5).(float64); ok {
		t.Fatal("a finite number is a JSON number")
	}
}

func TestK12xPaySpreadListKeepsLoneSurrogateWhole(t *testing.T) {
	got, err := paySpreadList("\xed\xa0\x80a")
	if err != nil || len(got) != 2 || got[0] != "\xed\xa0\x80" || got[1] != "a" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := paySpreadList("\xed\xa0\x80"); err != nil || len(got) != 1 || got[0] != "\xed\xa0\x80" {
		t.Fatalf("a trailing lone surrogate: %q %v", got, err)
	}
}

func TestK12xPayValidateNamesTheOffendingField(t *testing.T) {
	for _, k := range []string{"perTransactionCap", "autoApproveThreshold", "cumulativeCap"} {
		in := paySpreadObj(payKill2Base(t))
		in["strictMinorUnits"] = true
		in[k] = jsNumber(1.5)
		_, err := BuildPaymentMandate(in)
		if err == nil || !strings.Contains(err.Error(), "buildPaymentMandate: "+k+" must be a safe integer in minor units") {
			t.Fatalf("%s: %v", k, err)
		}
	}
}

func k12xSeed() []byte {
	seed := make([]byte, 32)
	seed[0] = 7
	return seed
}

func TestK12xChargeToPCActnSignerAndCounterErrors(t *testing.T) {
	m := payKill2Mandate(t, nil)
	ch := n1wCharge(m, jsNumber(100))
	opts := func(extra map[string]any) map[string]any {
		o := map[string]any{"signerSecret": k12xSeed(), "counter": jsNumber(1), "now": jsNumber(1000), "aud": "x"}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	if res, err := ChargeToPCActn(m, ch, opts(nil)); err != nil || res == nil {
		t.Fatalf("precondition: %v %v", res, err)
	}
	if res, err := ChargeToPCActn(m, ch, opts(map[string]any{"signerSecret": "not bytes"})); err == nil || res != nil || !strings.Contains(err.Error(), "signerSecret must be a 32-byte Ed25519 seed") {
		t.Fatalf("signerSecret: %v %v", res, err)
	}
	if res, err := ChargeToPCActn(m, ch, opts(map[string]any{"signerSecret": []byte{1, 2}})); err == nil || res != nil {
		t.Fatalf("a short seed must be refused: %v %v", res, err)
	}
	for name, c := range map[string]any{"fraction": jsNumber(1.5), "string": "x"} {
		if res, err := ChargeToPCActn(m, ch, opts(map[string]any{"counter": c})); err == nil || res != nil || !strings.Contains(err.Error(), "counter must be an integer") {
			t.Fatalf("%s: %v %v", name, res, err)
		}
	}
	if res, err := ChargeToPCActn(m, ch, opts(map[string]any{"chain": []any{map[string]any{}}})); err == nil || res != nil {
		t.Fatalf("a chain that is not a capability must not build a PCActn: %v %v", res, err)
	}
	bad := n1wCharge(m, jsNumber(1.5))
	if res, err := ChargeToPCActn(m, bad, opts(nil)); err == nil || res != nil || !strings.Contains(err.Error(), "amount must be a non-negative integer in minor units") {
		t.Fatalf("amount: %v %v", res, err)
	}
}

func TestK12xSharedTokenLimitsRefusals(t *testing.T) {
	mk := func(aat, pe any) map[string]any {
		terms := map[string]any{"autoApproveThreshold": aat, "currency": "USD"}
		if pe != nil {
			terms["periodEnd"] = pe
		}
		return map[string]any{"terms": terms, "budget": map[string]any{"B": jsNumber(100)}}
	}
	if out, err := SharedPaymentTokenLimits(mk(jsNumber(0), nil), jsNumber(1)); err == nil || out != nil || !strings.Contains(err.Error(), "no autonomous spend capacity is left") {
		t.Fatalf("no capacity: %v %v", out, err)
	}
	if out, err := SharedPaymentTokenLimits(mk(jsNumber(10), "soon"), jsNumber(1)); err == nil || out != nil || !strings.Contains(err.Error(), "periodEnd must be an epoch-ms time") {
		t.Fatalf("periodEnd: %v %v", out, err)
	}
	if out, err := SharedPaymentTokenLimits(mk(jsNumber(10), jsNumber(5000)), jsNumber(5000)); err == nil || out != nil || !strings.Contains(err.Error(), "the mandate period has ended") {
		t.Fatalf("ended at now: %v %v", out, err)
	}
	if out, err := SharedPaymentTokenLimits(mk(jsNumber(10), jsNumber(5000)), jsNumber(4999)); err != nil || out["max_amount"] == nil {
		t.Fatalf("one ms before the end is fine: %v %v", out, err)
	}
	if out, err := SharedPaymentTokenLimits(map[string]any{"terms": map[string]any{"autoApproveThreshold": jsNumber(10), "currency": "USD"}}, jsNumber(1)); err == nil || out != nil {
		t.Fatalf("a mandate without a budget: %v %v", out, err)
	}
}

func TestK12xReconcileSettlementNeedsStringCurrencies(t *testing.T) {
	ok := map[string]any{"id": "a", "currency": "usd"}
	for name, pair := range map[string][2]map[string]any{
		"settled":  {ok, {"authorizationId": "a", "currency": jsNumber(5)}},
		"approved": {{"id": "a", "currency": jsNumber(5)}, {"authorizationId": "a", "currency": "usd"}},
	} {
		if out, err := ReconcileSettlement(pair[0], pair[1]); err == nil || out != nil || !strings.Contains(err.Error(), "currency.toUpperCase is not a function") {
			t.Fatalf("%s: %v %v", name, out, err)
		}
	}
}
