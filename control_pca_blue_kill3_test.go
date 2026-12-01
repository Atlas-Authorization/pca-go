package pca

import "testing"

// An action whose catalog entry names no amount field moves no money, even if params carry an empty-named member.
func TestP2xControlMoneyAmountNeedsAnAmountField(t *testing.T) {
	agent := &FacadeAgent{Policy: &CompiledPolicy{Actions: []CatalogAction{{Verb: "x.free"}}}}
	e := &controlPcaEpisode{blue: &ControlPcaBlue{Agent: agent, Catalog: NewCatalog(nil)}}
	params := map[string]any{"": 5.0}
	for _, verb := range []string{"x.free", "x.unknown"} {
		if got := e.MoneyAmount(map[string]any{"verb": verb, "params": params}); got != 0 {
			t.Errorf("%s: amount %v", verb, got)
		}
	}
}
