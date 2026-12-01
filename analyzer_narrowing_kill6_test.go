package pca

import (
	"fmt"
	"testing"
)

func k1xEnumObserved(n int) []any {
	var obs []any
	for i := 0; i < n; i++ {
		obs = append(obs, n1wLedger("a", map[string]any{"k": fmt.Sprintf("v%d", i)}))
	}
	return obs
}

func k1xInConditions(t *testing.T, res map[string]any) int {
	t.Helper()
	prop, ok := res["proposal"].(map[string]any)
	if !ok {
		t.Fatalf("no proposal: %v", res)
	}
	n := 0
	for _, p := range prop["predicates"].([]any) {
		w, _ := p.(map[string]any)["where"].([]any)
		for _, c := range w {
			if c.(map[string]any)["op"] == "in" {
				n++
			}
		}
	}
	return n
}

// The default enum limit is 8 distinct values: eight are listed, nine are not.
func TestK1xNarrowingDefaultEnumLimitIsEight(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a"}}}
	if got := k1xInConditions(t, anlSuggestNarrowing(policy, k1xEnumObserved(8), nil)); got != 1 {
		t.Errorf("eight values: %d in-conditions", got)
	}
	if got := k1xInConditions(t, anlSuggestNarrowing(policy, k1xEnumObserved(9), nil)); got != 0 {
		t.Errorf("nine values: %d in-conditions", got)
	}
}
