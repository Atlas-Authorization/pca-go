package pca

import "testing"

const p4xAdmitMsg = "admitIntentAction: an event and a Verify function are required"

// Either missing piece alone is refused, and Verify never runs.
func TestP4xAdmitIntentActionRequiresEventAndVerify(t *testing.T) {
	_, err := AdmitIntentAction(ishKillStore{}, IntentAdmission{
		Session: "s", Root: map[string]any{}, Event: map[string]any{"id": "e"},
	})
	if err == nil || err.Error() != p4xAdmitMsg {
		t.Fatalf("no Verify: %v", err)
	}
	called := false
	_, err = AdmitIntentAction(ishKillStore{}, IntentAdmission{
		Session: "s", Root: map[string]any{},
		Verify: func(acc map[string]any) (bool, any, error) { called = true; return true, nil, nil },
	})
	if err == nil || err.Error() != p4xAdmitMsg || called {
		t.Fatalf("no Event: %v called=%v", err, called)
	}
}

// An absent earlier ceiling layer is skipped, and a later one that fails still names itself.
func TestP4xDecideLayersAbsentCeilingContinues(t *testing.T) {
	g := map[string]any{"site": map[string]any{"predicates": []any{}}, "task": []any{}}
	r := DecideLayers(g, map[string]any{})
	if r["decision"] != "ceiling" || r["layer"] != "site" {
		t.Fatalf("got %v", r)
	}
	g = map[string]any{"std": map[string]any{"predicates": []any{}}, "task": []any{}}
	r = DecideLayers(g, map[string]any{})
	if r["decision"] != "ceiling" || r["layer"] != "std" {
		t.Fatalf("got %v", r)
	}
}
