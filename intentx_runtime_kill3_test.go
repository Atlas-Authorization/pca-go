package pca

import (
	"fmt"
	"testing"
)

func TestIxRuntimeK8xEffectContextCarriesTheSubject(t *testing.T) {
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible", "dims": []any{}}
	with := ixEffectContext(vs, map[string]any{"verb": "pay", "values": map[string]any{"subject.role": "admin"}}, nil)
	if fmt.Sprint(with["subject"]) != "map[role:admin]" {
		t.Fatalf("subject %v", with["subject"])
	}
	without := ixEffectContext(vs, map[string]any{"verb": "pay", "values": map[string]any{}}, nil)
	if _, has := without["subject"]; has {
		t.Fatalf("no subject was named: %v", without)
	}
}

func TestIxRuntimeK8xSetOfNothingIsAnEmptyList(t *testing.T) {
	if got := ixSetOf(nil); got == nil || len(got) != 0 {
		t.Fatalf("%#v", got)
	}
}

func TestIxRuntimeK8xCardCutPartsAreAdjacent(t *testing.T) {
	card := map[string]any{"partial": []any{map[string]any{"path": "action.params.amount", "kind": "num", "lo": 0.0, "hi": 10.0}}}
	run := func(key string) string {
		r := ixParseCardAnswer(card, map[string]any{"answer": "partly", "path": "action.params.amount", key: 4.0})
		a, _ := r["answer"].(map[string]any)
		if r["ok"] != true {
			t.Fatalf("%s: %v", key, r)
		}
		return fmt.Sprint(a["parts"])
	}
	if got := run("upTo"); got != "[map[hi:4 lo:0 y:1] map[hi:10 lo:5 y:0]]" {
		t.Fatalf("upTo: %s", got)
	}
	if got := run("from"); got != "[map[hi:3 lo:0 y:0] map[hi:10 lo:4 y:1]]" {
		t.Fatalf("from: %s", got)
	}
}
