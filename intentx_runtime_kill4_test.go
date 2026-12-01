package pca

import (
	"fmt"
	"testing"
)

// A condition with no field is not a leaf: it names nothing the effect must supply.
func TestP8xPostconditionLeafNeedsAField(t *testing.T) {
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible", "dims": []any{}}
	o := map[string]any{"verb": "pay", "values": map[string]any{}}
	pcs := []any{map[string]any{"id": "p0", "verb": "pay", "where": []any{map[string]any{"ref": "env.effect.amount", "op": "eq"}}}}
	r := ixCheckPostconditions(vs, o, map[string]any{}, pcs)
	if fmt.Sprint(r["missing"]) != "[]" || fmt.Sprint(r["checked"]) != "[p0]" {
		t.Fatalf("got %v", r)
	}
}

// Something that is neither a string nor a list cannot be made a set.
func TestP8xSetOfRefusesANonIterable(t *testing.T) {
	_, err := ixTry(func() any { return ixSetOf(5.0) })
	if err == nil || err.Error() != "object is not iterable" {
		t.Fatalf("got %v", err)
	}
	if got := ixSetOf("aab"); fmt.Sprint(got) != "[a b]" {
		t.Fatalf("string: %v", got)
	}
}

func p8xNumCard(slots ...any) map[string]any { return map[string]any{"partial": slots} }

// When a card lists a field twice, the first listing is the one answered.
func TestP8xCardAnswerUsesTheFirstListingOfAField(t *testing.T) {
	card := p8xNumCard(
		map[string]any{"path": "action.params.amount", "kind": "num", "lo": 0.0, "hi": 10.0},
		map[string]any{"path": "action.params.amount", "kind": "num", "lo": 0.0, "hi": 100.0})
	r := ixParseCardAnswer(card, map[string]any{"answer": "partly", "path": "action.params.amount", "upTo": 50.0})
	if r["ok"] != false || r["error"] != "upTo must be an integer in [0, 9]" {
		t.Fatalf("got %v", r)
	}
}

// A cut strictly inside the range is accepted.
func TestP8xCardAnswerAcceptsAnInnerUpTo(t *testing.T) {
	card := p8xNumCard(map[string]any{"path": "action.params.amount", "kind": "num", "lo": 0.0, "hi": 10.0})
	r := ixParseCardAnswer(card, map[string]any{"answer": "partly", "path": "action.params.amount", "upTo": 5.0})
	a, _ := r["answer"].(map[string]any)
	if r["ok"] != true || a["kind"] != "partial" {
		t.Fatalf("got %v", r)
	}
	r = ixParseCardAnswer(card, map[string]any{"answer": "partly", "path": "action.params.amount", "upTo": 10.0})
	if r["ok"] != false {
		t.Fatalf("an upTo at the top of the range cuts nothing: %v", r)
	}
}
