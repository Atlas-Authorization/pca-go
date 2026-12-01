package pca

import "testing"

// A condition on a non-numeric operator is skipped; the scan goes on to the numeric bounds after it.
func TestK2xPolicyCiNonBindingConditionsSkipNonNumericOps(t *testing.T) {
	eq := map[string]any{"field": "f", "op": "eq", "value": 1.0}
	gt := func(v float64) map[string]any { return map[string]any{"field": "f", "op": "gt", "value": v} }
	got := pciNonBindingConditions([]any{eq, gt(1), gt(5)}, 0)
	if len(got) != 1 {
		t.Fatalf("a non-numeric operator must be skipped, not end the scan: %v", got)
	}
}
