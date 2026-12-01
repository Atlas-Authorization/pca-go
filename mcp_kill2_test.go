package pca

import (
	"strings"
	"testing"
)

func TestN5wMcpJSStrAndIndex(t *testing.T) {
	if got := mcpJSStr(true); got != "true" {
		t.Errorf("true: %q", got)
	}
	if got := mcpJSStr(false); got != "false" {
		t.Errorf("false: %q", got)
	}
	if got := mcpJSStr(struct{}{}); got != "{}" {
		t.Errorf("a non-JSON value: %q", got)
	}
	if got := mcpIndex("ab", "1"); got != "b" {
		t.Errorf("index 1: %v", got)
	}
	if got := mcpIndex("ab", "2"); got != nil {
		t.Errorf("index past the end: %#v", got)
	}
}

func TestN5wMcpParseChallengesTrailingBackslash(t *testing.T) {
	got := McpParseChallenges(`Bearer a="x\`)
	if len(got) != 1 || got[0].(map[string]any)["scheme"] != "bearer" {
		t.Fatalf("got %#v", got)
	}
}

func TestN5wMcpFlattenBudgetAndDepth(t *testing.T) {
	// the last node of the budget is still flattened
	got, err := mcpFlatten(map[string]any{"type": "string"}, &mcpCtx{left: 1}, "w", 0)
	if err != nil || got["type"] != "string" {
		t.Errorf("last budgeted node: %v %v", got, err)
	}
	// a reference that does not resolve is quoted up to 120 units
	ref := "#/" + strings.Repeat("a", 130)
	c := &mcpCtx{left: 100}
	if _, err := mcpFlatten(map[string]any{"$ref": ref}, c, "w", 0); err != nil {
		t.Fatal(err)
	}
	if len(c.todo) != 1 || !strings.Contains(c.todo[0].(string), "'"+ref[:120]+"'") || strings.Contains(c.todo[0].(string), ref[:121]) {
		t.Errorf("note: %v", c.todo)
	}
	// nesting deeper than 8 is noted
	var nest func(n int) any
	nest = func(n int) any {
		if n == 0 {
			return map[string]any{"type": "string"}
		}
		return map[string]any{"anyOf": []any{nest(n - 1)}}
	}
	c = &mcpCtx{left: 1000}
	if _, err := mcpFlatten(nest(12), c, "w", 0); err != nil {
		t.Fatal(err)
	}
	if len(c.todo) == 0 || !strings.Contains(c.todo[0].(string), "deeper than 8") {
		t.Errorf("deep nesting: %v", c.todo)
	}
	c = &mcpCtx{left: 1000}
	if _, err := mcpFlatten(nest(6), c, "w", 0); err != nil || len(c.todo) != 0 {
		t.Errorf("shallow nesting: %v %v", c.todo, err)
	}
}

func TestN5wMcpFlattenUnions(t *testing.T) {
	c := &mcpCtx{left: 100}
	got, err := mcpFlatten(map[string]any{"anyOf": []any{map[string]any{"type": "null"}}}, c, "w", 0)
	if err != nil || len(got) != 0 || len(c.todo) != 1 || !strings.Contains(c.todo[0].(string), "a union of 0 schemas") {
		t.Errorf("only null: %v %v %v", got, c.todo, err)
	}
	got, err = mcpFlatten(map[string]any{"oneOf": []any{map[string]any{"const": "a"}, map[string]any{"const": "a"}}}, &mcpCtx{left: 100}, "w", 0)
	enum, _ := got["enum"].([]any)
	if err != nil || len(enum) != 1 || enum[0] != "a" {
		t.Errorf("a repeated constant: %v %v", got, err)
	}
	orig := map[string]any{"const": "x"}
	if _, err := mcpFlatten(orig, &mcpCtx{left: 100}, "w", 0); err != nil {
		t.Fatal(err)
	}
	if _, has := orig["enum"]; has {
		t.Error("the input schema was modified")
	}
}

func TestN5wMcpDeclShapes(t *testing.T) {
	c := func() *mcpCtx { return &mcpCtx{left: 100} }
	d, err := mcpDecl("n", map[string]any{"type": []any{"string", "integer"}}, true, c())
	if err != nil || d["type"] != "string" {
		t.Errorf("first non-null type: %v %v", d, err)
	}
	d, err = mcpDecl("n", map[string]any{"type": "array", "items": map[string]any{"type": []any{"integer", "null"}}}, true, c())
	if err != nil || d["items"] != "integer" {
		t.Errorf("array of integer-or-null: %v %v", d, err)
	}
	d, err = mcpDecl("n", map[string]any{"type": "array", "items": map[string]any{"type": []any{}}}, true, c())
	if err != nil || d["type"] != "array" {
		t.Errorf("array with an empty item type list: %v %v", d, err)
	}
	if _, has := d["items"]; has {
		t.Errorf("an empty item type list declares no items: %v", d)
	}
	bad := map[string]any{"allOf": []any{map[string]any{"required": 5.0}}}
	if _, err := mcpDecl("n", map[string]any{"type": "array", "items": bad}, true, c()); err == nil {
		t.Error("an item schema error must surface")
	}
}

func TestN5wMcpNameOK(t *testing.T) {
	for n, want := range map[string]bool{"": false, "a": true, "z": true, "A": true, "Z": true, "0": true, "9": true, "_": true, "a-b": false, "a b": false,
		"`": false, "{": false, "@": false, "[": false, "/": false, ":": false, strings.Repeat("a", 64): true, strings.Repeat("a", 65): false} {
		if got := mcpNameOK(n); got != want {
			t.Errorf("mcpNameOK(%q) = %v", n, got)
		}
	}
}

func TestN5wMcpDraftAndDecisionErrors(t *testing.T) {
	site := map[string]any{"site": "s", "aud": "a", "version": "1"}
	if _, err := McpDraftActionSchema("x", site); err == nil || !strings.Contains(err.Error(), "tools must be an array") {
		t.Errorf("tools: %v", err)
	}
	if _, err := McpDraftActionSchema([]any{}, "x"); err == nil || !strings.Contains(err.Error(), "site must be an object") {
		t.Errorf("site: %v", err)
	}
	bad := map[string]any{"allOf": []any{map[string]any{"required": 5.0}}}
	if _, err := McpDraftActionSchema([]any{map[string]any{"name": "t", "inputSchema": bad}}, site); err == nil {
		t.Error("an inputSchema error must surface")
	}
	if _, err := McpApplySchemaDecisions("x", map[string]any{}); err == nil || !strings.Contains(err.Error(), "the draft must be an object") {
		t.Errorf("draft: %v", err)
	}
	if _, err := McpApplySchemaDecisions(map[string]any{}, "x"); err == nil || !strings.Contains(err.Error(), "decisions must be an object") {
		t.Errorf("decisions: %v", err)
	}
	if _, err := McpApplySchemaDecisions(map[string]any{}, map[string]any{"verbs": map[string]any{"a": map[string]any{}}}); err == nil || !strings.Contains(err.Error(), "the draft has no verbs list") {
		t.Errorf("verbs list: %v", err)
	}
	if _, err := McpConformToolCall(map[string]any{}, "t", map[string]any{}); err == nil {
		t.Error("a schema without verbs must be an error")
	}
}

func TestN5wMcpApplyDecisionsFirstMatchingVerb(t *testing.T) {
	draft := map[string]any{"verbs": []any{
		map[string]any{"verb": "a", "reversibility": "irreversible"},
		map[string]any{"verb": "a", "reversibility": "irreversible"},
	}}
	out, err := McpApplySchemaDecisions(draft, map[string]any{"verbs": map[string]any{"a": map[string]any{"reversibility": "reversible"}}})
	if err != nil {
		t.Fatal(err)
	}
	vs := out["verbs"].([]any)
	if vs[0].(map[string]any)["reversibility"] != "reversible" || vs[1].(map[string]any)["reversibility"] != "irreversible" {
		t.Errorf("only the first matching verb is updated: %v", vs)
	}
}
