package pca

import "testing"

func TestKillLatticeViewDropsVetoedCells(t *testing.T) {
	doc := killDoc(t, "ref-intent-lattice.json.gz")
	cases, _ := doc["cases"].([]any)
	args := ixL(normalizeJSONOrdered(vecObj(cases[0])["args"]))
	omega := ixM(args[0])
	obs := []any{map[string]any{"verb": "stripe.refund", "values": map[string]any{"action.params.amount": 9.0, "action.params.recipient": "bob"}, "y": 0.0, "source": "runtime"}}
	l := ixRfMk(omega, map[string]any{}, obs)
	ceilings := ixMkMust(IntentCeilingAdmitters(map[string]any{}))
	view := ixMkMust(IntentLatticeView(l, ceilings))
	key := func(c map[string]any) string { return jsValueString(c["verb"]) + "|" + ixCellKeyJoin(c["cell"]) }
	listed := map[string]bool{}
	for _, k := range []string{"effective", "uncertain", "ceiling"} {
		for _, cv := range ixL(view[k]) {
			listed[key(ixM(cv))] = true
		}
	}
	vetoed := 0
	for _, cv := range l.Cells() {
		c := ixM(cv)
		if c["vetoed"] != true {
			continue
		}
		vetoed++
		if listed[key(c)] {
			t.Fatalf("a vetoed cell must not appear in the lattice: %v", key(c))
		}
	}
	if vetoed == 0 {
		t.Fatal("the runtime refusal must veto at least one cell")
	}
}
