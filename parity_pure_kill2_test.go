package pca

import (
	"strings"
	"testing"
)

// parity_pure.go ResolveReversibilityClass: no node named never matches a plan node whose id is the empty string.
func TestN1xResolveReversibilityClassNoNodeNamed(t *testing.T) {
	plan := []any{map[string]any{"id": "", "reversibility_class": "r1"}}
	act := map[string]any{"action": map[string]any{"verb": "v"}}
	if c, ok := ResolveReversibilityClass(act, plan, nil); ok || c != nil {
		t.Fatalf("%v %v", c, ok)
	}
	if c, ok := ResolveReversibilityClass(act, plan, ""); !ok || c != "r1" {
		t.Fatalf("an explicit empty id names that node: %v %v", c, ok)
	}
}

// parity_pure.go CollectObligations: a rule id is at most 64 UTF-16 units; a rule whose `when` is false adds no duty.
func TestN1xCollectObligationsIdLengthAndFalseWhen(t *testing.T) {
	obs := []any{map[string]any{"kind": "log", "due": 1.0}}
	rule := func(id string, field string) []any {
		return []any{map[string]any{"id": id, "when": map[string]any{"field": field, "op": "exists", "value": true}, "obligations": obs}}
	}
	run := func(rules []any) map[string]any {
		return CollectObligations(rules, map[string]any{"env": map[string]any{"here": 1.0}})
	}
	if r := run(rule(strings.Repeat("a", 64), "env.here")); r["ok"] != true || len(r["obligations"].([]any)) != 1 {
		t.Errorf("64 units: %v", r)
	}
	if r := run(rule(strings.Repeat("a", 65), "env.here")); r["ok"] != false || r["reason"] != "obligation rule 0 is malformed" {
		t.Errorf("65 units: %v", r)
	}
	if r := run(rule("r", "env.absent")); r["ok"] != true || len(r["obligations"].([]any)) != 0 {
		t.Errorf("a false when adds a duty: %v", r)
	}
}
