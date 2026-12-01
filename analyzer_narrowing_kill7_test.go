package pca

import "testing"

// Exactly minSamples hits is enough to propose a condition.
func TestK10xNarrowingMinSamplesInclusiveForConditions(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a"}}}
	obs := []any{n1wLedger("a", map[string]any{"k": "v0"})}
	res := anlSuggestNarrowing(policy, obs, map[string]any{"minSamples": 1.0})
	if got := k1xInConditions(t, res); got != 1 {
		t.Fatalf("one sample at minSamples 1: %d in-conditions", got)
	}
}

// Mixed string and number samples propose no condition (and do not throw).
func TestK10xNarrowingMixedValuesProposeNothing(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a"}}}
	obs := []any{
		n1wLedger("a", map[string]any{"k": "x"}),
		n1wLedger("a", map[string]any{"k": "y"}),
		n1wLedger("a", map[string]any{"k": 3.0}),
	}
	res := anlSuggestNarrowing(policy, obs, map[string]any{"minSamples": 1.0})
	if got := k1xInConditions(t, res); got != 0 {
		t.Fatalf("mixed samples: %d in-conditions", got)
	}
}

// A "*" entry in a verb list is never an unused verb and does not end the scan of the entries after it.
func TestK10xNarrowingWildcardVerbSkippedNotFatal(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": []any{"*", "b"}}}}
	opts := map[string]any{"catalog": map[string]any{"b": n1wSpec(0.5, "reversible"), "unknown.any": n1wSpec(0.2, "reversible")}}
	fs := n1wFindings(anlSuggestNarrowing(policy, []any{n1wLedger("a", map[string]any{})}, opts))
	if len(fs) != 1 || fs[0]["kind"] != "unused-verb" || fs[0]["verb"] != "b" || fs[0]["predicate"] != 0 {
		t.Fatalf("findings: %v", fs)
	}
}

// Only samples the predicate matches count toward the largest observed value of a cap.
func TestK10xNarrowingCapIgnoresNonMatchingActions(t *testing.T) {
	obs := []any{n1wLedger("a", map[string]any{"n": 10.0}), n1wLedger("z", map[string]any{"n": 90.0})}
	opts := map[string]any{"minSamples": 1.0}
	fs := n1wFindings(anlSuggestNarrowing(n1wCapPolicy(), obs, opts))
	if len(fs) != 1 || fs[0]["kind"] != "unreached-cap" {
		t.Fatalf("findings: %v", fs)
	}
}
