package pca

import "testing"

// A null caveat context that leaves a time caveat closed offers no wait repair (a wait needs a clock to read) and does not throw.
func TestK2xFlipNullCaveatContextOffersNoWait(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{kill5FlipPred("r1")},
		"caveats":    []any{map[string]any{"type": "not_before", "at": 1000.0}},
	}
	got, err := anlTry(func() any {
		return kill5FlipRun(policy, kill5FlipAction("r1", map[string]any{}), map[string]any{"caveatContext": nil})
	})
	if err != nil {
		t.Fatalf("must not read a clock off a null context: %v", err)
	}
	res := got.(map[string]any)
	if res["current"] != "deny" {
		t.Fatalf("a closed caveat must deny: %v", res["current"])
	}
	if reps := kill5FlipRepairs(t, res); len(reps) != 0 {
		t.Fatalf("repairs: %v", res["repairs"])
	}
}
