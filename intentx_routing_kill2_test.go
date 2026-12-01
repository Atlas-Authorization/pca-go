package pca

import "testing"

func TestL6RtRouteAtTheUnconfirmedBoundaryStaysAllow(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "a", "reversibility": "reversible", "dims": []any{}}}}
	l := ixNewLearner(omega, nil, nil)
	o := map[string]any{"verb": "a", "values": map[string]any{}}
	l.Acceptance(o) // refresh the posterior so the pinned value below is kept
	m := l.model("a")
	m.p[0] = 1 - 1e-12
	r, err := IntentRouteAction(l, o, map[string]any{"hMax": 1000.0})
	if err != nil {
		t.Fatal(err)
	}
	if r["route"] != "allow" || r["judges"] != false {
		t.Fatalf("got %v", r)
	}
}
