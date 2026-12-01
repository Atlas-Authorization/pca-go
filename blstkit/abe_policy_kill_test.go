package blstkit

import (
	"encoding/json"
	"fmt"
	"testing"
)

func apLeaf(a string) map[string]any { return map[string]any{"kind": "leaf", "attr": a} }

func apGate(t int, of ...any) map[string]any {
	return map[string]any{"kind": "gate", "t": json.Number(fmt.Sprint(t)), "of": of}
}

func apLeaves(prefix string, n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = apLeaf(fmt.Sprintf("%s%d", prefix, i))
	}
	return out
}

func apAll(n int, prefix string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return out
}

func TestAbePolicyKillIllFormedUTF16(t *testing.T) {
	for s, want := range map[string]bool{
		"":             false,
		"plain":        false,
		"a\xED":        true,
		"\xED\xA0\x80": true,
		"\xEDx":        true,
		"퟿":       false, // ED 9F BF: the last code point before the surrogates
		"":       false, // EE A0 80: a valid sequence whose second octet is >= A0
		"\xff":         true,
	} {
		if got := isIllFormedUTF16(s); got != want {
			t.Fatalf("%q: got %v want %v", s, got, want)
		}
	}
}

func TestAbePolicyKillNumbers(t *testing.T) {
	if f, ok := jsFloat("3"); ok || f != 0 {
		t.Fatal("a non-number must not parse")
	}
	if isNum("x", 0) || isNum(json.Number("1"), 0) || !isNum(json.Number("0"), 0) {
		t.Fatal("isNum")
	}
	if f, ok := isPosInt(json.Number("1")); !ok || f != 1 {
		t.Fatal("1 is a positive integer")
	}
	for _, bad := range []any{json.Number("0"), json.Number("-1"), json.Number("1.5"), json.Number("x"), "1"} {
		if _, ok := isPosInt(bad); ok {
			t.Fatalf("%v accepted", bad)
		}
	}
}

func TestAbePolicyKillNormalize(t *testing.T) {
	a := map[string]any{"attr": "a"}
	b := map[string]any{"attr": "b"}
	wantWhy := func(p any, want string) {
		t.Helper()
		if tr, why := AbeNormalizePolicy(p); tr != nil || why != want {
			t.Fatalf("got %v %q, want %q", tr, why, want)
		}
	}
	for _, k := range []string{"allOf", "anyOf", "threshold", "of"} {
		wantWhy(map[string]any{"attr": "a", k: []any{a}}, "policy: a leaf must not mix 'attr' with a gate")
	}
	wantWhy(map[string]any{"allOf": []any{a}, "threshold": json.Number("1"), "of": []any{a}},
		"policy: ambiguous node (allOf, threshold); a gate must use exactly one of allOf/anyOf/threshold")
	wantWhy(map[string]any{"anyOf": []any{a}, "of": []any{a}},
		"policy: ambiguous node (anyOf, of); a gate must use exactly one of allOf/anyOf/threshold")
	wantWhy(map[string]any{"threshold": json.Number("3"), "of": []any{a, b}},
		"policy: threshold 3 exceeds the number of branches (2)")
	wantWhy(map[string]any{"threshold": json.Number("1e23"), "of": []any{a}},
		"policy: threshold 100000000000000000000000 exceeds the number of branches (1)")
	tr, why := AbeNormalizePolicy(map[string]any{"threshold": json.Number("2"), "of": []any{a, b}})
	if why != "" || tr["t"] != json.Number("2") {
		t.Fatalf("a threshold equal to the branch count is valid: %v %q", tr, why)
	}
	if tr, why = AbeNormalizePolicy(map[string]any{"threshold": json.Number("1"), "of": []any{a}}); why != "" || tr["t"] != json.Number("1") {
		t.Fatalf("threshold 1: %v %q", tr, why)
	}
}

func TestAbePolicyKillParseTreeRefusals(t *testing.T) {
	bad := map[string]any{
		"empty attr":      map[string]any{"kind": "leaf", "attr": ""},
		"ill-formed attr": map[string]any{"kind": "leaf", "attr": "\xff"},
		"extra leaf key":  map[string]any{"kind": "leaf", "attr": "a", "x": 1},
		"non-string attr": map[string]any{"kind": "leaf", "attr": 5},
		"t zero":          map[string]any{"kind": "gate", "t": json.Number("0"), "of": []any{apLeaf("a")}},
		"t not a number":  map[string]any{"kind": "gate", "t": "x", "of": []any{apLeaf("a")}},
		"t too large":     apGate(2, apLeaf("a")),
		"empty of":        apGate(1),
		"of not a list":   map[string]any{"kind": "gate", "t": json.Number("1"), "of": "x"},
		"extra gate key":  map[string]any{"kind": "gate", "t": json.Number("1"), "of": []any{apLeaf("a")}, "x": 1},
	}
	for name, tr := range bad {
		m, _ := tr.(map[string]any)
		if got := AbePolicyAttributes(m); got != nil {
			t.Fatalf("%s: accepted (%v)", name, got)
		}
		if AbeSatisfies(m, []string{"a", ""}) {
			t.Fatalf("%s: satisfied", name)
		}
	}
	if AbeSatisfies(nil, []string{"a"}) || AbePolicyAttributes(nil) != nil {
		t.Fatal("a nil tree must be refused")
	}
}

func TestAbePolicyKillTreeBudgets(t *testing.T) {
	// exactly 1024 nodes (a gate with 1023 leaves) is within the budget
	edge := apGate(1, apLeaves("a", 1023)...)
	if !AbeSatisfies(edge, []string{"a0"}) {
		t.Fatal("a 1024-node tree must be accepted")
	}
	if got := AbePolicyAttributes(edge); len(got) != 1023 {
		t.Fatalf("attributes of the 1024-node tree: %d", len(got))
	}
	// 1202 nodes spread over two gates (each gate stays under the per-gate cap)
	over := apGate(1, append(apLeaves("a", 600), apGate(1, apLeaves("b", 600)...))...)
	if AbeSatisfies(over, []string{"a0"}) || AbePolicyAttributes(over) != nil {
		t.Fatal("an over-budget tree must be refused")
	}
	// exactly ten nested gates is within the depth cap, eleven is not
	var chain any = apLeaf("deep")
	for i := 0; i < 10; i++ {
		chain = apGate(1, chain)
	}
	if !AbeSatisfies(chain.(map[string]any), []string{"deep"}) || len(AbePolicyAttributes(chain.(map[string]any))) != 1 {
		t.Fatal("ten nested gates must be accepted")
	}
	deeper := apGate(1, chain)
	if AbeSatisfies(deeper, []string{"deep"}) || AbePolicyAttributes(deeper) != nil {
		t.Fatal("eleven nested gates must be refused")
	}
}

func TestAbePolicyKillAttributesSortedDistinct(t *testing.T) {
	tr := apGate(1, apLeaf("b"), apLeaf("a"), apLeaf("b"))
	got := AbePolicyAttributes(tr)
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("got %v", got)
	}
}
