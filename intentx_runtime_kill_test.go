package pca

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestIxRuntimePostconditionsSkipOtherVerbsAndCheckPlainFields(t *testing.T) {
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible",
		"dims": []any{map[string]any{"path": "action.params.amount", "kind": "num", "lo": 0.0, "hi": 10.0}}}
	o := map[string]any{"verb": "pay", "values": map[string]any{"action.params.amount": 5.0}}
	pcs := []any{
		map[string]any{"id": "p0", "verb": "other", "where": []any{map[string]any{"field": "action.params.amount", "op": "eq", "value": 5.0}}},
		map[string]any{"id": "p1", "verb": "pay", "where": []any{map[string]any{"field": "action.params.nope", "op": "eq", "value": 1.0}}},
	}
	r := ixCheckPostconditions(vs, o, map[string]any{}, pcs)
	if r["status"] != "violated" || fmt.Sprint(r["violated"]) != "[p1]" || fmt.Sprint(r["checked"]) != "[p1]" {
		t.Fatalf("got %v", r)
	}
}

func TestIxRuntimeFactOfRefusesAnOutOfRangeCell(t *testing.T) {
	d := map[string]any{"path": "action.params.kind", "kind": "cat", "values": []any{map[string]any{"kind": "exact", "value": "a"}}}
	_, err := ixTry(func() any { return ixFactOf(d, 5) })
	if err == nil || !strings.Contains(err.Error(), "cell index out of range") {
		t.Fatalf("got %v", err)
	}
}

func TestIxRuntimeQuestionCardRefusesAShortCell(t *testing.T) {
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible",
		"dims": []any{map[string]any{"path": "action.params.kind", "kind": "cat", "values": []any{map[string]any{"kind": "exact", "value": "a"}}}}}
	_, err := ixTry(func() any {
		return ixQuestionCard(map[string]any{"verbs": []any{vs}}, map[string]any{"verb": "pay", "cell": []any{}}, nil)
	})
	if err == nil || !strings.Contains(err.Error(), "cell index missing") {
		t.Fatalf("got %v", err)
	}
}

func TestIxRuntimeStringsNeedsAList(t *testing.T) {
	_, err := ixTry(func() any { return ixStrings("x") })
	if err == nil || err.Error() != "input.notFor.filter is not a function" {
		t.Fatalf("got %v", err)
	}
}

func TestIxRuntimeIsIntNotNegZero(t *testing.T) {
	for _, c := range []struct {
		x    any
		want bool
	}{{0.0, true}, {3.0, true}, {math.Copysign(0, -1), false}, {math.Inf(-1), false}, {math.Inf(1), false}, {1.5, false}, {math.NaN(), false}, {"3", false}} {
		if got := ixIsIntNotNeg0(c.x); got != c.want {
			t.Errorf("%v: got %v", c.x, got)
		}
	}
}

func TestIxRuntimeCardExceptCutsAreSorted(t *testing.T) {
	card := map[string]any{"partial": []any{map[string]any{"path": "action.params.amount", "kind": "num", "lo": 0.0, "hi": 10.0}}}
	r := ixParseCardAnswer(card, map[string]any{"answer": "partly", "path": "action.params.amount", "except": []any{7.0, 3.0}})
	a, _ := r["answer"].(map[string]any)
	if r["ok"] != true || fmt.Sprint(a["cuts"]) != "[3 7]" {
		t.Fatalf("got %v", r)
	}
}
