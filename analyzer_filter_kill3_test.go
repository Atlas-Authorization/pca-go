package pca

import "testing"

func TestK2xTypeofNamesScalars(t *testing.T) {
	if got := anlTypeof(true); got != "boolean" {
		t.Errorf("bool: %q", got)
	}
	if got := anlTypeof("x"); got != "string" {
		t.Errorf("string: %q", got)
	}
	if got := anlTypeof(1.5); got != "number" {
		t.Errorf("number: %q", got)
	}
}

// A policy whose decision is never admits no row, whatever its body holds.
func TestK2xFilterNeverDecisionIsFalse(t *testing.T) {
	out := anlToFilter(map[string]any{"decision": "never"}, map[string]any{})
	l12WantSQL(t, out, "FALSE", nil)
}

// A resource matcher that is not a string cannot compile.
func TestK2xFilterNonStringResourceCannotCompile(t *testing.T) {
	out := l12Compile([]any{map[string]any{"resource": 5.0}}, []any{})
	l12WantReason(t, out, "filter compilation error")
}

func TestK2xEvalFilterEqAndNe(t *testing.T) {
	cmp := func(op string) map[string]any {
		return map[string]any{"t": "cmp", "col": "c", "op": op, "v": "x"}
	}
	hit, miss := map[string]any{"c": "x"}, map[string]any{"c": "y"}
	if got := anlEvalFilter(cmp("eq"), hit); got != true {
		t.Errorf("eq hit: %v", got)
	}
	if got := anlEvalFilter(cmp("eq"), miss); got != false {
		t.Errorf("eq miss: %v", got)
	}
	if got := anlEvalFilter(cmp("ne"), hit); got != false {
		t.Errorf("ne hit: %v", got)
	}
	if got := anlEvalFilter(cmp("ne"), miss); got != true {
		t.Errorf("ne miss: %v", got)
	}
}
