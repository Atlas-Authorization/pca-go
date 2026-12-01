package pca

import (
	"fmt"
	"testing"
)

// Precision bounds are only computed for 1..600 predictions, so flagging more than 600 entries on a trait
// while the rules add it to only a few leaves the error from the suggested score observable on its own.
func TestK12xEvalSuggestedScoreErrorSurfaces(t *testing.T) {
	var es []any
	for i := 0; i < 650; i++ {
		e := aevkEntry(fmt.Sprintf("d%d", i), "openapi", fmt.Sprintf("d%d", i))
		e["method"], e["path"] = "DELETE", fmt.Sprintf("/d%d", i)
		es = append(es, e)
	}
	for i := 0; i < 50; i++ {
		e := aevkEntry(fmt.Sprintf("g%d", i), "openapi", fmt.Sprintf("g%d", i))
		e["path"] = fmt.Sprintf("/g%d", i)
		es = append(es, e)
	}
	rules := map[string]any{"version": "v", "rules": []any{map[string]any{"id": "r1", "match": map[string]any{"path_re": "^/g"}, "adds": []any{"pca.destructive"}}}}
	ok, err := ActionEvalSuggest(es, rules, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ok["flagged"].([]any) {
		m := s.(map[string]any)
		p, _ := jsNum(m["predicted"])
		if p != 0 && p <= 600 {
			t.Fatalf("precondition: flagged precision must not be bounded: %v", m)
		}
	}
	if st := n8yEvalStat(t, ok["suggested"], "destructive"); st["predicted"] != jsNumber(50) {
		t.Fatalf("precondition: 50 additions: %v", st)
	}
	zero := 0.0
	if _, err := ActionEvalSuggest(es, rules, nil, &zero); err == nil {
		t.Fatal("an invalid alpha must fail the suggested score")
	}
}
