package pca

import "testing"

func TestN2xDecideOutcomeLayersDeniesAtAcceptanceFloor(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	m := l.models[0]
	l.refresh(m)
	m.p[0] = 1e-12
	d := IntentDecideOutcomeLayers(l, nil, ixk3Out("v", 0))
	if d["decision"] != "intent_denied" {
		t.Fatalf("an acceptance of exactly 1e-12 is denied: %v", d)
	}
}
