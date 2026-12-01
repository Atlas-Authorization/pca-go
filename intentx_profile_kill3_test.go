package pca

import "testing"

// intentx_profile.go ixProfileShapeError: exactly 2000 prior observations are allowed, 2001 are refused.
func TestN1xProfilePriorObservationCap(t *testing.T) {
	body := ixPfKillSigned(t, ixPfKillBody())
	delete(body, "sig")
	obsList := func(n int) []any {
		l := make([]any, n)
		for i := range l {
			l[i] = map[string]any{"verb": "x", "values": map[string]any{}, "y": 0.0, "at": 5.0}
		}
		return l
	}
	prior := func(n int) map[string]any { return map[string]any{"observations": obsList(n), "maps": []any{}} }
	if got := ixProfileShapeError(ixPfKillWith(body, "prior", prior(2000)), false); got != "" {
		t.Fatalf("2000 observations are allowed: %q", got)
	}
	if got := ixProfileShapeError(ixPfKillWith(body, "prior", prior(2001)), false); got != "prior.observations must be at most 2000" {
		t.Fatalf("2001 observations are refused: %q", got)
	}
}
