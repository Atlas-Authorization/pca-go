package pca

import (
	"math"
	"testing"
)

func TestL4IxPpmRounding(t *testing.T) {
	if got := ixPpm(0.25); got != 250000 {
		t.Fatalf("0.25 is 250000 ppm: %v", got)
	}
	if got := ixPpm(0.0000005); got != 1 {
		t.Fatalf("half a ppm rounds up: %v", got)
	}
}

func TestL4IxMemberOfNullFails(t *testing.T) {
	_, err := ixTry(func() any { return ixMember(nil, "k") })
	if err == nil || err.Error() != "Cannot read properties of null (reading 'k')" {
		t.Fatalf("got %v", err)
	}
}

func TestL4IxRuleVetoersAsAStringAndOtherTypes(t *testing.T) {
	n := ixNormalizeRule(map[string]any{"kind": "unanimity", "vetoers": "a"}, []string{"a", "b"})
	veto := ixL(n["veto"])
	if len(veto) != 2 || veto[0] != true || veto[1] != false {
		t.Fatalf("each character of a string is one vetoer: %v", veto)
	}
	_, err := ixTry(func() any { return ixNormalizeRule(map[string]any{"kind": "unanimity", "vetoers": 5.0}, []string{"a"}) })
	if err == nil || err.Error() != "rule.vetoers is not iterable" {
		t.Fatalf("got %v", err)
	}
}

func TestL4IxWeightedThresholdOfOneIsValid(t *testing.T) {
	n := ixNormalizeRule(map[string]any{"weights": map[string]any{"a": 1.0}, "threshold": 1.0}, []string{"a"})
	if n["threshold"] != 1.0 {
		t.Fatalf("got %v", n)
	}
}

func TestL4IxJointAcceptanceThresholdBounds(t *testing.T) {
	for _, th := range []float64{-1, float64(1<<24 + 1)} {
		_, err := ixTry(func() any {
			return ixJointAcceptance(map[string]any{"threshold": th, "weights": []any{}, "veto": []any{}}, []any{})
		})
		if err == nil || err.Error() != "bad threshold" {
			t.Fatalf("threshold %v: %v", th, err)
		}
	}
}

// A state with no mass contributes nothing, even when the acceptance probability is not a number.
func TestL4IxJointAcceptanceSkipsEmptyStates(t *testing.T) {
	n := map[string]any{"threshold": 2.0, "weights": []any{1.0}, "veto": []any{false}}
	got := ixJointAcceptance(n, []any{math.NaN()})
	if got != 0 {
		t.Fatalf("got %v", got)
	}
}

func l4Omega(rev string, approx []any, dims ...any) map[string]any {
	return map[string]any{"approximate": approx, "verbs": []any{map[string]any{"verb": "v", "reversibility": rev, "dims": dims}}}
}

func l4CatDim(values ...any) map[string]any {
	return map[string]any{"path": "x", "kind": "cat", "values": values}
}

func l4Val(kind, v string) any { return map[string]any{"kind": kind, "value": v} }

func TestL4IxCommonRefinementUnknownReversibilityLosesToAKnownOne(t *testing.T) {
	r := ixCommonRefinement([]any{l4Omega("weird", []any{}), l4Omega("reversible", []any{})})
	if got := ixM(ixL(r["verbs"])[0])["reversibility"]; got != "reversible" {
		t.Fatalf("got %v", got)
	}
}

func TestL4IxCommonRefinementKeepsApproximateAndPrefixValues(t *testing.T) {
	a := l4Omega("reversible", []any{"v"}, l4CatDim(l4Val("prefix", "pre")))
	b := l4Omega("reversible", []any{}, l4CatDim(l4Val("exact", "E")))
	r := ixCommonRefinement([]any{a, b})
	if ap := ixL(r["approximate"]); len(ap) != 1 || ap[0] != "v" {
		t.Fatalf("approximate: %v", r["approximate"])
	}
	vals := ixL(ixM(ixL(ixM(ixL(r["verbs"])[0])["dims"])[0])["values"])
	if len(vals) != 3 || ixM(vals[0])["value"] != "E" || ixM(vals[1])["kind"] != "prefix" || ixM(vals[1])["value"] != "pre" {
		t.Fatalf("values: %v", vals)
	}
}

func TestL4IxCommonRefinementRefusesAKindClash(t *testing.T) {
	num := map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 1.0, "cuts": []any{}, "dist": "uniform"}
	_, err := ixTry(func() any { return ixCommonRefinement([]any{l4Omega("reversible", []any{}, num), l4Omega("reversible", []any{}, l4CatDim())}) })
	if err == nil || err.Error() != "commonRefinement: x is numeric in one space and categorical in another" {
		t.Fatalf("got %v", err)
	}
}

// A path that is listed twice in the first space is merged into its first occurrence.
func TestL4IxCommonRefinementMergesIntoTheFirstMatchingDimension(t *testing.T) {
	a := l4Omega("reversible", []any{}, l4CatDim(l4Val("exact", "A")), l4CatDim(l4Val("exact", "B")))
	b := l4Omega("reversible", []any{}, l4CatDim(l4Val("exact", "C")))
	r := ixCommonRefinement([]any{a, b})
	dims := ixL(ixM(ixL(r["verbs"])[0])["dims"])
	first := ixL(ixM(dims[0])["values"])
	if len(dims) != 2 || len(first) != 3 || ixM(first[0])["value"] != "A" || ixM(first[1])["value"] != "C" {
		t.Fatalf("dims: %v", dims)
	}
}
