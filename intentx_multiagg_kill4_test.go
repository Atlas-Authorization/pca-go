package pca

import (
	"strings"
	"testing"
)

// "hi" ranks strictly after "lo" (9 vs 8). The key collection is pinned to hi-before-lo so only the rank can reorder them.
func TestP1xMultiaggKeyOrderHiAfterLo(t *testing.T) {
	prev := ixMaKeys
	ixMaKeys = func(map[string]any) []string { return []string{"hi", "lo"} }
	defer func() { ixMaKeys = prev }()
	got := ixMaOrdered(map[string]any{"hi": 2.0, "lo": 1.0})
	if got != `{"lo":1,"hi":2}` {
		t.Fatalf("%s", got)
	}
}

func TestP1xAggregateMapsEachInputMustBeASinglePrincipalMap(t *testing.T) {
	rule := map[string]any{"kind": "unanimity"}
	for name, edit := range map[string]func(m map[string]any){
		"already aggregated": func(m map[string]any) { m["aggregation"] = map[string]any{} },
		"two principals":     func(m map[string]any) { m["principals"] = []any{"p", "q"} },
		"no intent_ref":      func(m map[string]any) { m["intent_ref"] = 5.0 },
	} {
		a, b := ixMaKillMap("a"), ixMaKillMap("b")
		edit(a)
		_, err := IntentAggregateMaps([]any{a, b}, rule, nil)
		if err == nil || !strings.Contains(err.Error(), "every input must be a single-principal map with an intent_ref") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
