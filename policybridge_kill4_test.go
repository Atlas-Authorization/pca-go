package pca

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestN3zPbInnerLessEntries(t *testing.T) {
	for in, want := range map[string]string{"": "", "a": "", "ab": "", "(x)": "x", "[a, b]": "a, b"} {
		if got := pbInner(in); got != want {
			t.Errorf("pbInner(%q) = %q, want %q", in, got, want)
		}
	}
	if pbLess("a", "a") || !pbLess("a", "b") || pbLess("b", "a") {
		t.Error("pbLess is a strict order")
	}
	if kv, ok := pbEntries("x"); ok || kv != nil {
		t.Errorf("a string has no entries: %v %v", kv, ok)
	}
	if kv, ok := pbEntries(nil); ok || kv != nil {
		t.Errorf("null has no entries: %v %v", kv, ok)
	}
	if kv, ok := pbEntries([]any{"p"}); !ok || len(kv) != 1 || kv[0].k != "0" {
		t.Errorf("array entries: %v %v", kv, ok)
	}
}

func TestN3zPbEntityUIDRefusal(t *testing.T) {
	if u, ok := pbEntityUID("nope"); ok || u != "" {
		t.Errorf("not an entity: %q %v", u, ok)
	}
	if u, ok := pbEntityUID(` Doc::"d1" `); !ok || u != "Doc::d1" {
		t.Errorf("entity: %q %v", u, ok)
	}
}

func TestN3zCedarBlockWithoutPadding(t *testing.T) {
	res := TranslateCedar(`permit(principal, action, resource) when {context.a == 1};`, false)
	p := res["predicates"].([]any)
	if len(p) != 1 {
		t.Fatalf("predicates: %v", res)
	}
	where := p[0].(map[string]any)["where"].([]any)
	if len(where) != 1 || !reflect.DeepEqual(where[0], any(map[string]any{"field": "env.a", "op": "eq", "value": 1.0})) {
		t.Fatalf("the whole block text is read: %v", where)
	}
}

func TestN3zCedarWordOpActionAndLists(t *testing.T) {
	got := pbBuildWordOp("action", "in", `Action::"read"`)
	if got == nil || !reflect.DeepEqual(got["value"], any([]any{"read"})) {
		t.Errorf("a bare action entity is one verb: %v", got)
	}
	if got := pbBuildWordOp("action", "in", `[Action::"read", foo]`); got != nil {
		t.Errorf("a non-entity in the verb list refuses the condition: %v", got)
	}
	got = pbBuildWordOp("context.a", "in", `["a", "b"`)
	if got == nil || !reflect.DeepEqual(got["value"], any([]any{"a", "b"})) {
		t.Errorf("an unclosed list keeps its last item: %v", got)
	}
}

func TestN3zRegoParenStatementIsUnmodeled(t *testing.T) {
	res := RegoToPca("package p\ndefault allow = false\nallow {\n  input.name == \"a(b\"\n}\n")
	if len(res["predicates"].([]any)) != 0 || !strings.Contains(kwpb3Skipped(res), `unmodeled statement "input.name == "a(b""`) {
		t.Fatalf("a statement with a parenthesis is dropped: %v", res)
	}
}

func TestN3zOpenfgaWildcardDepthStartsAtZero(t *testing.T) {
	rels := map[string]any{}
	for i := 0; i < 33; i++ {
		rels[fmt.Sprintf("r%d", i)] = map[string]any{"computedUserset": map[string]any{"relation": fmt.Sprintf("r%d", i+1)}}
	}
	rels["r33"] = map[string]any{"this": map[string]any{}}
	res := OpenfgaToPca(kwpb3Model(rels), []any{kwpb3Tuple("user:*", "r33", "doc:1")})
	v := kwpb3Verbs(res)
	if !v["r1|doc:1"] || !v["r33|doc:1"] {
		t.Fatalf("a public chain that ends at depth 32 holds: %v", v)
	}
	if v["r0|doc:1"] {
		t.Fatalf("a public chain that ends at depth 33 does not hold: %v", v)
	}
}

func TestN3zOpenfgaObjectWithEmptyType(t *testing.T) {
	m := kwpb3Model(map[string]any{"viewer": map[string]any{"this": map[string]any{}}})
	res := OpenfgaToPca(m, []any{kwpb3Tuple("user:alice", "viewer", ":a")})
	if !strings.Contains(kwpb3Skipped(res), `object :a: type "" not defined in model`) {
		t.Fatalf("an object with an empty type name: %v", kwpb3Skipped(res))
	}
}
