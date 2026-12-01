package pca

import (
	"fmt"
	"reflect"
	"testing"
)

// 24 same-role params: Go randomises map order, so an unsorted result equals the sorted one with probability 1/24! (about 1.6e-24)
// per call; over 200 calls the mutant passes with probability far below 1e-12. The real source never fails.
func TestKillActionDeriveNamesWithRoleSorted(t *testing.T) {
	params := map[string]any{}
	var want []string
	for i := 0; i < 24; i++ {
		n := fmt.Sprintf("p%02d", i)
		params[n] = map[string]any{"role": "r"}
		want = append(want, n)
	}
	d := adkDef(params, nil)
	for i := 0; i < 200; i++ {
		if got := adNamesWithRole(d, "r"); !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d: %v", i, got)
		}
	}
}

// 20 params share one currency with distinct exponents; the last parameter visited wins the unit, so the sorted order makes p19 win.
// Unsorted, p19 is last with probability 1/20 per call, so 200 calls pass the mutant with probability 20^-200 (below 1e-250).
func TestKillActionDeriveOntologySortedParams(t *testing.T) {
	params := map[string]any{}
	for i := 0; i < 20; i++ {
		params[fmt.Sprintf("p%02d", i)] = map[string]any{"type": "integer", "unit": map[string]any{"kind": "money", "ccy": "usd", "exp": i}}
	}
	defs := []any{adkDef(params, nil)}
	for i := 0; i < 200; i++ {
		o, err := ActionToOntology(defs, coreRegistry, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(o["units"], map[string]any{"usd": map[string]any{"kind": "money", "exponent": 19}}) {
			t.Fatalf("run %d: %v", i, o["units"])
		}
	}
}
