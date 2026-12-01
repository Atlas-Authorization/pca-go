package pca

import "testing"

func TestM4xGoalEncodeBoundRefusesAnUnknownAggregate(t *testing.T) {
	if m := kcMsg(func() { goalEncBCore(map[string]any{"agg": "nope"}) }); m != `unknown aggregate: "nope"` {
		t.Fatalf("%q", m)
	}
}

func TestM4xGoalTapeFromJSONRefusalMessages(t *testing.T) {
	if m := kcMsg(func() { goalTapeFromJSON("x") }); m != "tape: array expected" {
		t.Errorf("not an array: %q", m)
	}
	for name, v := range map[string]any{"not a pair": []any{"x"}, "three members": []any{[]any{"k", 1.0, 2.0}}, "empty pair": []any{[]any{}}} {
		if m := kcMsg(func() { goalTapeFromJSON(v) }); m != "malformed token" {
			t.Errorf("%s: %q", name, m)
		}
	}
}
