package pca

import (
	"testing"
	"time"
)

func TestCompilePolicyExplicitClockWinsOverNow(t *testing.T) {
	at := int64(1000)
	pol, err := CompilePolicy(PolicyOptions{Permissions: map[string][]string{"stripe": {"refund"}}, Limits: map[string]string{"stripe.refund": "$500/day"}, Now: 5, At: &at})
	if err != nil {
		t.Fatal(err)
	}
	pm := pol.Limits["stripe.refund"].PeriodMs
	if pm == 0 {
		t.Fatal("the day limit has no period")
	}
	var got any
	for _, c := range pol.Caveats {
		if m := c.(map[string]any); m["type"] == "expires" {
			got = m["at"]
		}
	}
	if got != at+pm {
		t.Fatalf("expires.at = %v, want %d", got, at+pm)
	}
}

func TestDryRunAtNormalizesParams(t *testing.T) {
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Goal: "refunds", Permissions: map[string][]string{"stripe": {"refund"}}, Limits: map[string]string{"refund": "$500/day"}, Aud: "ins_test"})
	if err != nil {
		t.Fatal(err)
	}
	// a typed number is normalized to JSON before the predicates see it
	r := ag.DryRunAt("stripe.refund", "charge:ch_1", map[string]any{"amount": uint8(20), "currency": "usd", "charge": "ch_1"}, time.Now().UnixMilli())
	if !r.Allowed {
		t.Fatalf("a typed in-cap amount was refused: %s", r.Reason)
	}
}

func TestDryRunAtBadUTF8AtDepthLimit(t *testing.T) {
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Goal: "refunds", Permissions: map[string][]string{"stripe": {"refund"}}, Aud: "ins_test"})
	if err != nil {
		t.Fatal(err)
	}
	// the string sits at reflect depth 2 + 2*4999 = 10000, the deepest level badUTF8 still inspects
	var v any = "bad\xff"
	for i := 0; i < 4999; i++ {
		v = []any{v}
	}
	r := ag.DryRunAt("stripe.refund", "charge:ch_1", map[string]any{"k": v}, 1)
	if r.Allowed || len(r.Reason) < 19 || r.Reason[:19] != "params are not JSON" {
		t.Fatalf("invalid UTF-8 at the depth limit was not refused: %+v", r)
	}
}
