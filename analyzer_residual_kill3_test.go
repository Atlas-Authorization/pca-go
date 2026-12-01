package pca

import (
	"strings"
	"testing"
)

func n6yResVetoPolicy(kind string, when map[string]any) map[string]any {
	return map[string]any{
		"predicates": []any{map[string]any{"verb": "a", "resource": "*"}},
		"vetoes":     []any{map[string]any{"id": "v1", "kind": kind, "when": when}},
	}
}

// A deny veto that matches the known verb and every resource makes the residual "never"; a narrower or non-deny veto does not.
func TestN6yResidualUnconditionalDenyVetoIsNever(t *testing.T) {
	known := map[string]any{"verb": "a"}
	for name, when := range map[string]map[string]any{
		"no resource":   {"verb": "a"},
		"star resource": {"verb": "a", "resource": "*"},
	} {
		res := anlResidual(n6yResVetoPolicy("deny", when), known, nil)
		reason, _ := res["reason"].(string)
		if res["decision"] != "never" || !strings.Contains(reason, "applies to every completion") {
			t.Errorf("%s: %v", name, res)
		}
	}
	if res := anlResidual(n6yResVetoPolicy("deny", map[string]any{"verb": "a", "resource": "docs"}), known, nil); res["decision"] != "conditional" {
		t.Errorf("a veto on one resource is conditional: %v", res)
	}
	if res := anlResidual(n6yResVetoPolicy("approval", map[string]any{"verb": "a"}), known, nil); res["decision"] != "conditional" {
		t.Errorf("an approval veto is not a deny: %v", res)
	}
}

// A veto bound to a known amount at or below its threshold is dropped; above it, kept.
func TestN6yResidualVetoOverKnownPathDroppedWhenNotOver(t *testing.T) {
	v := map[string]any{"id": "v1", "kind": "deny", "when": map[string]any{"verb": "*"},
		"over": map[string]any{"path": "action.params.amount", "threshold": 10.0}}
	ctx := func(amount float64) map[string]any {
		return map[string]any{"action": map[string]any{"verb": "a", "resource": "x", "params": map[string]any{"amount": amount}}}
	}
	if got := anlPeVeto(v, ctx(5.0), nil, true, true); got != nil {
		t.Errorf("5 is not over 10: %v", got)
	}
	if got := anlPeVeto(v, ctx(50.0), nil, true, true); got == nil {
		t.Error("50 is over 10: the veto must stay")
	}
}

// A residual without a policy object is refused; a falsy meet leaves no meet member.
func TestN6yResidualPolicyShape(t *testing.T) {
	_, err := anlTry(func() any { return anlResidualPolicy(map[string]any{}) })
	if err == nil || !strings.Contains(err.Error(), "policy is not an object") {
		t.Fatalf("missing policy: %v", err)
	}
	own := anlResidualPolicy(map[string]any{"policy": map[string]any{"predicates": []any{}, "meet": false}})
	if _, has := own["meet"]; has {
		t.Fatalf("a falsy meet is dropped: %v", own)
	}
}

// A narrower range inside a wider one never shrinks it; equal hi shrinks the inclusive flag only when the new range says so.
func TestN6yResidualMergeContainedRangeKeepsHi(t *testing.T) {
	out := anlMergeRanges([]map[string]any{{"lo": 0.0, "hi": 10.0}, {"lo": 1.0, "hi": 5.0}})
	if len(out) != 1 || out[0]["hi"] != 10.0 {
		t.Fatalf("contained range: %v", out)
	}
	out = anlMergeRanges([]map[string]any{{"lo": 0.0, "hi": 10.0, "hiInclusive": true}, {"lo": 1.0, "hi": 5.0, "hiInclusive": true}})
	if len(out) != 1 || out[0]["hi"] != 10.0 || out[0]["hiInclusive"] != true {
		t.Fatalf("contained inclusive range: %v", out)
	}
	out = anlMergeRanges([]map[string]any{{"lo": 0.0, "hi": 10.0, "hiInclusive": true}, {"lo": 1.0, "hi": 10.0}})
	if len(out) != 1 || out[0]["hi"] != 10.0 || out[0]["hiInclusive"] != true {
		t.Fatalf("equal hi, not inclusive: %v", out)
	}
}
