package pca

import (
	"math"
	"reflect"
	"testing"
)

// A budget that exactly covers the cost of a machine-band action admits it (the budget must only be unable to cover it to step up).
func TestP7xSimulateBudgetExactlyCoveringCostAdmits(t *testing.T) {
	p := &CompiledPolicy{
		RiskPolicy: map[string]any{"bMax": 0.4, "lambda": 0.0, "kappa": 0.5, "theta1": 0.9, "theta2": 0.95},
		Predicates: []any{map[string]any{"verb": "kv.a", "resource": "*"}},
		Caveats:    []any{},
	}
	out := SimulatePolicy(p, []map[string]any{{"verb": "kv.a", "resource": "r"}}, nil, 0)
	res := out["results"].([]any)
	if len(res) != 1 {
		t.Fatalf("results: %v", res)
	}
	if m := res[0].(map[string]any); m["outcome"] != "auto" {
		t.Fatalf("an exactly covered cost must be admitted: %v", m)
	}
}

// A member that is neither a number, a string, an array nor a boolean reads as NaN, not as 0.
func TestP7xPolicySimNumberOfAnObjectIsNaN(t *testing.T) {
	if got := policySimNumber(map[string]any{"a": map[string]any{}}, "a"); !math.IsNaN(got) {
		t.Fatalf("got %v", got)
	}
	if got := policySimNumber(map[string]any{"a": 2.5}, "a"); got != 2.5 {
		t.Fatalf("got %v", got)
	}
}

// With many keys the order is fully determined: array-index keys ascending numerically, then every other key sorted.
func TestP7xPolicySimKeysManyKeysAreOrdered(t *testing.T) {
	m := map[string]string{}
	var want []string
	for _, k := range []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12"} {
		m[k] = ""
		want = append(want, k)
	}
	rest := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n"}
	for _, k := range rest {
		m[k] = ""
	}
	want = append(want, rest...)
	if got := policySimKeys(m); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}
