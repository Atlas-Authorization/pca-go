package pca

import (
	"math"
	"strings"
	"testing"
)

func psKillBroadVerbs(lints []any) []string {
	var out []string
	for _, l := range lints {
		m := l.(map[string]any)
		if m["code"] == "broad-resource" {
			msg := m["message"].(string)
			out = append(out, strings.SplitN(strings.TrimPrefix(msg, "'"), "'", 2)[0])
		}
	}
	return out
}

func TestPolicySimNzOnlyPassesPositiveFinite(t *testing.T) {
	for _, x := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -1, 0} {
		if got := policySimNz(x); got != 0 {
			t.Fatalf("policySimNz(%v) = %v", x, got)
		}
	}
	if policySimNz(0.5) != 0.5 || policySimNz(2) != 2 {
		t.Fatal("a positive finite value is returned unchanged")
	}
}

func TestPolicySimCostTreatsNonFiniteRiskAsOne(t *testing.T) {
	for _, r := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got := policySimCost(r, 10); got != 10 {
			t.Fatalf("policySimCost(%v, 10) = %v", r, got)
		}
	}
}

func TestPolicySimDenialEmptyPredicates(t *testing.T) {
	ctx := map[string]any{"action": map[string]any{"verb": "v", "resource": "r"}}
	if got := policySimDenial([]any{}, ctx); got != "envelope grants no predicates" {
		t.Fatalf("got %q", got)
	}
}

func TestPolicySimKeysIndexKeysFirst(t *testing.T) {
	got := policySimKeys(map[string]string{"1": "", "a": ""})
	if len(got) != 2 || got[0] != "1" || got[1] != "a" {
		t.Fatalf("got %v", got)
	}
}

// Each action is judged by the predicate of ITS verb: a narrow resource is not broad, "*" is.
func TestLintPolicyBroadResourceUsesOwnVerbPredicate(t *testing.T) {
	p := &CompiledPolicy{
		Actions: []CatalogAction{
			{Verb: "kv.a", Action: "a", Reversibility: "irreversible"},
			{Verb: "kv.b", Action: "b", Reversibility: "irreversible"},
		},
		Predicates: []any{
			map[string]any{"verb": "kv.a", "resource": "orders/*"},
			map[string]any{"verb": "kv.b", "resource": "*"},
		},
	}
	got := psKillBroadVerbs(LintPolicy(p, nil))
	if len(got) != 1 || got[0] != "kv.b" {
		t.Fatalf("broad-resource for %v", got)
	}
}

// rate_limited is the first class the broad-resource lint covers.
func TestLintPolicyBroadResourceCoversRateLimited(t *testing.T) {
	p := &CompiledPolicy{Actions: []CatalogAction{{Verb: "kv.c", Action: "c", Reversibility: "rate_limited"}}}
	got := psKillBroadVerbs(LintPolicy(p, nil))
	if len(got) != 1 || got[0] != "kv.c" {
		t.Fatalf("broad-resource for %v", got)
	}
	p.Actions[0].Reversibility = "reversible"
	if got := psKillBroadVerbs(LintPolicy(p, nil)); len(got) != 0 {
		t.Fatalf("reversible must not be linted: %v", got)
	}
}
