package pca

import "testing"

func TestM2xHopNarrowedEnvelopeCountsDefaultToZero(t *testing.T) {
	got := xpHopNarrowed(true, []any{map[string]any{"type": "envelope"}})
	if got != "grants envelope (0 predicate(s), 0 caveat(s))" {
		t.Fatalf("%q", got)
	}
	got = xpHopNarrowed(false, []any{map[string]any{"type": "envelope", "predicates": []any{1.0, 2.0}, "caveats": []any{1.0}}})
	if got != "narrows: envelope (2 predicate(s), 1 caveat(s))" {
		t.Fatalf("%q", got)
	}
}
