package pca

import "testing"

func TestP1xAggregateFidelityIsBelowOneWhenResidualRiskIsSmall(t *testing.T) {
	mk := func(ref string) map[string]any {
		m := ixMaKillMap(ref)
		for i, cv := range ixL(m["cells"]) {
			c := ixM(cv)
			c["p_ppm"] = 500000.0
			c["in_grant"] = i == 0
		}
		return m
	}
	res, err := IntentAggregateMaps([]any{mk("a"), mk("b")}, map[string]any{"kind": "unanimity"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// the granted cell carries part of the total residual risk (a ratio below 1, whatever the risk's absolute size)
	if f := ixF(ixM(res["metrics"])["fidelity_est_ppm"]); !(f > 0 && f < 1000000) {
		t.Fatalf("fidelity %v", f)
	}
}

func TestP1xAggregateFalsyOrgIsNotRecorded(t *testing.T) {
	res, err := IntentAggregateMaps([]any{ixMaKillMap("a"), ixMaKillMap("b")}, map[string]any{"kind": "unanimity"}, map[string]any{"a": "orgA", "b": ""})
	if err != nil {
		t.Fatal(err)
	}
	pp := ixL(ixM(res["aggregation"])["per_principal"])
	if len(pp) != 2 || ixM(pp[0])["org"] != "orgA" || ixHas(ixM(pp[1]), "org") {
		t.Fatalf("orgs: %v", pp)
	}
}
