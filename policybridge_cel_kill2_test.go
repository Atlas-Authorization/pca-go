package pca

import (
	"strings"
	"testing"
)

// A nesting overrun found at the end of the input is still reported at position 0 as too complex.
func TestN7yCelNestingOverrunAtEndOfInput(t *testing.T) {
	r := ParseCel(strings.Repeat("[", 33))
	if r["ok"] == true || r["code"] != "too_complex" || r["at"] != 0 {
		t.Fatalf("got %v", r)
	}
}

// Every `!` counts as a node against the 256-node budget.
func TestN7yCelNotOperatorsCountAsNodes(t *testing.T) {
	terms := func(n int) string {
		ts := make([]string, n)
		for i := range ts {
			ts[i] = "!a"
		}
		return strings.Join(ts, " || ")
	}
	if r := ParseCel(terms(60)); r["ok"] != true {
		t.Fatalf("60 negated terms are within the budget: %v", r)
	}
	if r := ParseCel(terms(100)); r["ok"] == true || r["code"] != "too_complex" {
		t.Fatalf("100 negated terms are over the budget: %v", r)
	}
}

// The guard turns a rejection into its error result and any other panic into the internal-error result.
func TestN7yCelGuardResults(t *testing.T) {
	got := pbCelGuard(func() map[string]any { panic("boom") })
	if got["ok"] != false || got["code"] != "syntax" || got["message"] != "internal error" || got["at"] != 0 {
		t.Fatalf("internal: %v", got)
	}
	got = pbCelGuard(func() map[string]any { panic(&pbReject{code: "too_complex", message: "m", at: 7}) })
	if got["ok"] != false || got["code"] != "too_complex" || got["message"] != "m" || got["at"] != 7 {
		t.Fatalf("rejection: %v", got)
	}
}

func TestN7yCelConditionsToPcaRefusesNonIterableItems(t *testing.T) {
	r, err := CelConditionsToPca("x", map[string]any{"vars": map[string]any{}})
	if err == nil || err.Error() != "items is not iterable" || r != nil {
		t.Fatalf("got %v %v", r, err)
	}
}
