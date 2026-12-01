package pca

import (
	"reflect"
	"testing"
)

// p5xObjDirectScoped is the objective result a direct ObjectiveRisk call gives over the fixture facts and the given scope.
func p5xObjDirectScoped(t *testing.T, commit map[string]any, reg *InMemoryInverseRegistry, gr *ObjResourceGraph, emb *NativeEmbedder, act map[string]any, scope *ObjScope) map[string]any {
	t.Helper()
	gd, _ := gr.Digest()
	pol, _ := RiskPolicyOf(DefaultRiskPolicy())
	direct, err := ObjectiveRisk(act, &ObjectiveRiskContext{Registry: reg, AuthorizedKinds: []string{"restore_session"}, Graph: gr, Embedder: emb,
		Goal: commit["goal"].(map[string]any), Commitments: RiskCommitments{RegistryDigest: reg.Digest(), GraphDigest: gd},
		Weights: pol.Weights, Taint: 1, Age: 1, Scope: scope})
	if err != nil || !direct.Valid {
		t.Fatalf("direct: %v %v", err, direct.Reasons)
	}
	return map[string]any{"mode": "objective", "inputs": map[string]any{"reversibility": direct.Inputs.Reversibility, "blastRadius": direct.Inputs.BlastRadius, "semanticDistance": direct.Inputs.SemanticDistance},
		"r": direct.R, "evidenceDigest": direct.EvidenceDigest}
}

func TestP5xResolveObjectiveRiskAppliesTheCommittedScope(t *testing.T) {
	commit, reg, gr, emb, act, instance := obFixture(t)
	depth := 3.0
	plain := ResolveObjectiveRisk(obGrant(commit(nil), true), act, instance, nil, nil)
	cases := []struct {
		name  string
		scope map[string]any
		want  *ObjScope
	}{
		{"both", map[string]any{"edgeKinds": []any{"owns"}, "maxDepth": depth}, &ObjScope{EdgeKinds: []string{"owns"}, MaxDepth: &depth}},
		{"edge kinds only", map[string]any{"edgeKinds": []any{"owns"}}, &ObjScope{EdgeKinds: []string{"owns"}}},
		{"max depth only", map[string]any{"maxDepth": depth}, &ObjScope{MaxDepth: &depth}},
	}
	for _, c := range cases {
		cm := commit(map[string]any{"scope": c.scope})
		got := ResolveObjectiveRisk(obGrant(cm, true), act, instance, nil, nil)
		want := p5xObjDirectScoped(t, cm, reg, gr, emb, act, c.want)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %v want %v", c.name, got, want)
		}
		if reflect.DeepEqual(got, plain) {
			t.Fatalf("%s: the scope must change the evidence", c.name)
		}
	}
}

func TestP5xResolveObjectiveRiskReportsAGraphThatCannotBeBuilt(t *testing.T) {
	commit, _, _, _, act, instance := obFixture(t)
	bad := map[string]any{"nodes": []any{map[string]any{"id": "a"}}, "edges": []any{map[string]any{"from": "a", "to": "missing", "kind": "owns"}}}
	if g, err := obBuildGraph(bad); g != nil || err == nil || err.Error() != "edge endpoints must exist" {
		t.Fatalf("obBuildGraph: %v %v", g, err)
	}
	got := ResolveObjectiveRisk(obGrant(commit(nil), true), act, l6ObjInstanceWith(instance, map[string]any{"graph": bad}), nil, nil)
	if want := l6ObjDeny("objective risk evaluation error (fail closed): edge endpoints must exist"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
