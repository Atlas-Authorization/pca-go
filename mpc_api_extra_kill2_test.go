package pca

import "testing"

// A party whose policy allows the action contributes allow 1, the threshold the policy demands and its quantised risk.
func TestN2zMpcEvaluatePartyAllowedTiers(t *testing.T) {
	const q = 100
	for _, c := range []struct {
		label string
		blast float64
		r     float64
		t     int
	}{{"calm: claim tier", 0.0, 0.0, 1}, {"blast radius 1: standard tier", 1.0, 0.3, 2}} {
		in := pvnInput(pvnGrant(nil, nil), pvnReadAction(map[string]any{}))
		in["risk"] = map[string]any{"semanticDistance": 0.0, "reversibility": 1.0, "blastRadius": c.blast, "taint": 0.0, "confidence": 1.0, "age": 0.0}
		v := MpcEvaluateParty(MpcPartyPolicy{ID: "p", DecideInput: in}, q)
		want := MpcDecisionVector{Allow: 1, T: c.t, RQuant: MpcQuantizeR(c.r, q)}
		if v != want {
			t.Fatalf("%s: got %+v want %+v", c.label, v, want)
		}
	}
}
