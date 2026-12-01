package pca

import (
	"reflect"
	"testing"
)

func l6ObjDeny(rs ...string) map[string]any {
	a := make([]any, len(rs))
	for i, r := range rs {
		a[i] = r
	}
	return map[string]any{"mode": "mismatch", "reasons": a, "onMismatch": "deny"}
}

// l6ObjDirect is the objective result a direct ObjectiveRisk call gives over the fixture facts.
func l6ObjDirect(t *testing.T, commit map[string]any, reg *InMemoryInverseRegistry, gr *ObjResourceGraph, emb *NativeEmbedder, act map[string]any,
	cal []float64, calDigest *string, taint, age float64) map[string]any {
	t.Helper()
	gd, _ := gr.Digest()
	pol, _ := RiskPolicyOf(DefaultRiskPolicy())
	direct, err := ObjectiveRisk(act, &ObjectiveRiskContext{Registry: reg, AuthorizedKinds: []string{"restore_session"}, Graph: gr, Embedder: emb,
		Goal: commit["goal"].(map[string]any), Commitments: RiskCommitments{RegistryDigest: reg.Digest(), GraphDigest: gd, CalibrationDigest: calDigest},
		Weights: pol.Weights, Taint: taint, Age: age, Calibration: cal})
	if err != nil || !direct.Valid {
		t.Fatalf("direct: %v %v", err, direct.Reasons)
	}
	return map[string]any{"mode": "objective", "inputs": map[string]any{"reversibility": direct.Inputs.Reversibility, "blastRadius": direct.Inputs.BlastRadius, "semanticDistance": direct.Inputs.SemanticDistance},
		"r": direct.R, "evidenceDigest": direct.EvidenceDigest}
}

func l6ObjInstanceWith(instance map[string]any, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range instance {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func TestL6ResolveObjectiveRiskEntryWithoutVerification(t *testing.T) {
	commit, _, gr, emb, act, instance := obFixture(t)
	reg2 := NewInMemoryInverseRegistry("acme").Register("revoke_session", InverseEntry{InverseKind: "restore_session", Fidelity: "exact"})
	c := commit(map[string]any{"registry_digest": reg2.Digest()})
	inst := l6ObjInstanceWith(instance, map[string]any{"registry": map[string]any{"trusted_verifiers": []any{"acme"}, "entries": []any{
		map[string]any{"verb": "revoke_session", "inverse_kind": "restore_session", "fidelity": "exact"}}}})
	got := ResolveObjectiveRisk(obGrant(c, true), act, inst, nil, nil)
	want := l6ObjDirect(t, c, reg2, gr, emb, act, nil, nil, 1, 1)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestL6ResolveObjectiveRiskNilInstanceMap(t *testing.T) {
	commit, _, _, _, act, _ := obFixture(t)
	got := ResolveObjectiveRisk(obGrant(commit(nil), true), act, map[string]any(nil), nil, nil)
	if !reflect.DeepEqual(got, l6ObjDeny("the grant commits objective-risk facts but the instance holds no objective-risk config")) {
		t.Fatalf("got %v", got)
	}
}

func TestL6ResolveObjectiveRiskBadEmbedderConfig(t *testing.T) {
	commit, _, _, _, act, instance := obFixture(t)
	cfg := map[string]any{"dims": 4.0, "ngramMin": 2.0, "ngramMax": 4.0, "seed": "s"}
	_, err := NativeHashEmbedder(cfg)
	if err == nil {
		t.Fatal("config must be invalid")
	}
	c := commit(map[string]any{"embedder": map[string]any{"scheme": "native", "model_id": "m", "config": cfg}})
	got := ResolveObjectiveRisk(obGrant(c, true), act, instance, nil, nil)
	if !reflect.DeepEqual(got, l6ObjDeny("objective risk evaluation error (fail closed): "+err.Error())) {
		t.Fatalf("got %v", got)
	}
}

func TestL6ResolveObjectiveRiskCalibration(t *testing.T) {
	commit, reg, gr, emb, act, instance := obFixture(t)
	scores := []float64{0, 0, 0, 0, 0, 0, 0}
	cd, err := CalibrationDigest(scores)
	if err != nil {
		t.Fatal(err)
	}
	list := func(n int, v float64) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = jsNumber(v)
		}
		return out
	}
	c := commit(map[string]any{"calibration_digest": cd})
	got := ResolveObjectiveRisk(obGrant(c, true), act, l6ObjInstanceWith(instance, map[string]any{"calibration": list(7, 0)}), nil, nil)
	want := l6ObjDirect(t, c, reg, gr, emb, act, scores, &cd, 1, 1)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("committed calibration: got %v want %v", got, want)
	}
	plain := ResolveObjectiveRisk(obGrant(commit(nil), true), act, instance, nil, nil)
	if plain["r"] == got["r"] {
		t.Fatalf("calibration did not change r: %v", plain["r"])
	}
	if bad := ResolveObjectiveRisk(obGrant(c, true), act, l6ObjInstanceWith(instance, map[string]any{"calibration": list(6, 0)}), nil, nil); !reflect.DeepEqual(bad, l6ObjDeny("calibration set does not match the committed digest")) {
		t.Fatalf("wrong set: %v", bad)
	}
	// a calibration set the grant did not commit to is ignored, not applied
	ignored := ResolveObjectiveRisk(obGrant(commit(nil), true), act, l6ObjInstanceWith(instance, map[string]any{"calibration": list(7, 0)}), nil, nil)
	if !reflect.DeepEqual(ignored, plain) {
		t.Fatalf("uncommitted calibration: got %v want %v", ignored, plain)
	}
}

func TestL6ResolveObjectiveRiskDefaultsAreTheWorstCase(t *testing.T) {
	commit, _, _, _, act, instance := obFixture(t)
	g := obGrant(commit(nil), true)
	one := 1.0
	base := ResolveObjectiveRisk(g, act, instance, &one, &one)
	if got := ResolveObjectiveRisk(g, act, instance, nil, &one); !reflect.DeepEqual(got, base) {
		t.Fatalf("nil taint: got %v want %v", got, base)
	}
	if got := ResolveObjectiveRisk(g, act, instance, &one, nil); !reflect.DeepEqual(got, base) {
		t.Fatalf("nil age: got %v want %v", got, base)
	}
	if got := ResolveObjectiveRisk(g, act, instance, nil, nil); !reflect.DeepEqual(got, base) {
		t.Fatalf("nil both: got %v want %v", got, base)
	}
}
