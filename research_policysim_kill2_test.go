package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestN5xPolicySimKeysAscendNumerically(t *testing.T) {
	got := policySimKeys(map[string]string{"10": "", "2": "", "a": "", "1": ""})
	if !reflect.DeepEqual(got, []string{"1", "2", "10", "a"}) {
		t.Fatalf("got %v", got)
	}
}

func n5xLintCodes(lints []any, code string) []string {
	var out []string
	for _, l := range lints {
		m := l.(map[string]any)
		if m["code"] == code {
			out = append(out, m["message"].(string))
		}
	}
	return out
}

// The first predicate of a verb decides whether it is broad; a predicate with no resource is broad.
func TestN5xLintBroadResourceFirstPredicateWins(t *testing.T) {
	p := &CompiledPolicy{
		Actions: []CatalogAction{{Verb: "kv.a", Action: "a", Reversibility: "irreversible"}, {Verb: "kv.n", Action: "n", Reversibility: "irreversible"}},
		Predicates: []any{
			map[string]any{"verb": "kv.a", "resource": "orders/*"},
			map[string]any{"verb": "kv.a", "resource": "*"},
			map[string]any{"verb": "kv.n"},
		},
	}
	got := n5xLintCodes(LintPolicy(p, nil), "broad-resource")
	if len(got) != 1 || !strings.HasPrefix(got[0], "'kv.n'") {
		t.Fatalf("broad-resource lints: %v", got)
	}
}

func TestN5xLintLargeAutonomyThreshold(t *testing.T) {
	mk := func(bMax float64) *CompiledPolicy {
		return &CompiledPolicy{RiskPolicy: map[string]any{"theta2": 0.5, "bMax": bMax, "kappa": 2.0}}
	}
	if got := n5xLintCodes(LintPolicy(mk(200), nil), "large-autonomy"); len(got) != 0 {
		t.Fatalf("a bound of exactly 100 is not large: %v", got)
	}
	got := n5xLintCodes(LintPolicy(mk(1000), nil), "large-autonomy")
	if len(got) != 1 || got[0] != "autonomous bound is 500× a max-risk action between human co-signs" {
		t.Fatalf("got %v", got)
	}
}

// A start time that is not finite leaves every untimed action without a usable time.
func TestN5xSimulateNegativeInfiniteStart(t *testing.T) {
	p := &CompiledPolicy{RiskPolicy: map[string]any{"bMax": 10.0, "lambda": 0.0, "kappa": 1.0, "theta1": 0.3, "theta2": 0.6}}
	out := SimulatePolicy(p, []map[string]any{{"verb": "kv.a", "resource": "r"}}, nil, math.Inf(-1))
	res := out["results"].([]any)
	if len(res) != 1 {
		t.Fatalf("one action gives one result: %v", res)
	}
	m := res[0].(map[string]any)
	if m["outcome"] != "deny" || m["reason"] != "action has no finite time" {
		t.Fatalf("got %v", m)
	}
}
