package pca

import (
	"math"
	"testing"
	"time"
)

func TestM2xDryRunAtEvaluatesCanonicallyRefusedFiniteParams(t *testing.T) {
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Goal: "refunds", Permissions: map[string][]string{"stripe": {"refund"}}, Limits: map[string]string{"refund": "$500/day"}, Aud: "ins_test"})
	if err != nil {
		t.Fatal(err)
	}
	// -0 is finite JSON the canonical profile refuses: the predicates still see the real params (amount, currency, charge)
	params := map[string]any{"amount": uint8(20), "currency": "usd", "charge": "ch_1", "z": math.Copysign(0, -1)}
	if _, err := normObj(params); err == nil {
		t.Fatal("precondition: normObj must refuse -0")
	}
	r := ag.DryRunAt("stripe.refund", "charge:ch_1", params, time.Now().UnixMilli())
	if !r.Allowed {
		t.Fatalf("finite non-canonical params were not evaluated as given: %s", r.Reason)
	}
}
