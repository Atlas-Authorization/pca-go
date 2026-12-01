package pca

import (
	"reflect"
	"testing"
)

func TestP6xMcpUnitsToStringLowSurrogateIsNeverAHighHalf(t *testing.T) {
	if got := mcpUnitsToString([]uint16{0xDC00, 0xDC00}); got != "\xed\xb0\x80\xed\xb0\x80" {
		t.Fatalf("%q", got)
	}
}

func TestP6xMcpIterLowSurrogatesDoNotPair(t *testing.T) {
	got, err := mcpIter("\xed\xb0\x80\xed\xb0\x80")
	if err != nil || !reflect.DeepEqual(got, []any{"\xed\xb0\x80", "\xed\xb0\x80"}) {
		t.Fatalf("%q %v", got, err)
	}
}

func TestP6xMcpParseChallengesEscapedQuoteAtTheEnd(t *testing.T) {
	got := McpParseChallenges(`Bearer a="x\"`)
	want := []any{map[string]any{"scheme": "bearer", "params": map[string]any{"a": `x"`}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%#v", got)
	}
}

func p6xStepUp(t *testing.T, requested []any, scope string) map[string]any {
	t.Helper()
	got, err := McpPlanStepUp(403.0, `Bearer error="insufficient_scope", scope="`+scope+`"`, map[string]any{"requested": requested, "attempts": 0.0})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestP6xMcpPlanStepUpKeepsEachScopeOnce(t *testing.T) {
	got := p6xStepUp(t, []any{"a"}, "a b")
	if got["action"] != "scope" || !reflect.DeepEqual(got["scopes"], []any{"a", "b"}) {
		t.Fatalf("%v", got)
	}
}

func TestP6xMcpPlanStepUpSortIsStableForEqualUnits(t *testing.T) {
	const pairAsLoneHalves = "\xed\xa0\x80\xed\xb0\x80"
	const rune1 = "\U00010000"
	got := p6xStepUp(t, []any{pairAsLoneHalves, rune1}, "z")
	if got["action"] != "scope" || !reflect.DeepEqual(got["scopes"], []any{"z", pairAsLoneHalves, rune1}) {
		t.Fatalf("%q", got["scopes"])
	}
}

func TestP6xMcpFlattenNodeBudgetNote(t *testing.T) {
	c := &mcpCtx{left: 1}
	if _, err := mcpFlatten(map[string]any{"anyOf": []any{map[string]any{"type": "string"}}}, c, "w", 0); err != nil {
		t.Fatal(err)
	}
	want := []any{"w: schema expansion stopped after 20000 nodes (declared string; refine or drop)"}
	if !reflect.DeepEqual(c.todo, want) {
		t.Fatalf("%q", c.todo)
	}
}

func TestP6xMcpFlattenABareArrayIsAnEmptySchema(t *testing.T) {
	got, err := mcpFlatten([]any{1.0}, &mcpCtx{left: 10}, "w", 0)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("%#v %v", got, err)
	}
}

func TestP6xMcpFlattenRefDropsOnlyTheRefMember(t *testing.T) {
	root := map[string]any{"definitions": map[string]any{"x": map[string]any{"type": "string"}}}
	got, err := mcpFlatten(map[string]any{"$ref": "#/definitions/x", "description": "d"}, &mcpCtx{root: root, left: 100}, "w", 0)
	if err != nil || !reflect.DeepEqual(got, map[string]any{"type": "string", "description": "d"}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP6xMcpFlattenKeepsANonArrayAllOf(t *testing.T) {
	got, err := mcpFlatten(map[string]any{"allOf": "x", "type": "string"}, &mcpCtx{left: 10}, "w", 0)
	if err != nil || !reflect.DeepEqual(got, map[string]any{"allOf": "x", "type": "string"}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP6xMcpFlattenAllOfPropagatesANestedError(t *testing.T) {
	nested := map[string]any{"allOf": []any{map[string]any{"allOf": []any{map[string]any{"required": 5.0}}}}}
	got, err := mcpFlatten(nested, &mcpCtx{left: 100}, "w", 0)
	if got != nil || err == nil || err.Error() != "w: required: value is not iterable" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP6xMcpFlattenKeepsAnExplicitEnumBesideConst(t *testing.T) {
	got, err := mcpFlatten(map[string]any{"const": "x", "enum": []any{"x", "y"}}, &mcpCtx{left: 10}, "w", 0)
	if err != nil || !reflect.DeepEqual(got["enum"], []any{"x", "y"}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP6xMcpDraftMaxLengthAndItemErrors(t *testing.T) {
	entry, _ := killDraftEntry(t, map[string]any{"name": "t", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{
		"s1": map[string]any{"type": "string", "maxLength": 1.0},
		"s0": map[string]any{"type": "string", "maxLength": 0.0},
	}}})
	params := entry["params"].(map[string]any)
	if g, _ := params["action.params.s1"].(map[string]any); g == nil || g["max_len"] != 1.0 {
		t.Errorf("maxLength 1 is kept: %v", g)
	}
	if g, _ := params["action.params.s0"].(map[string]any); g == nil || g["max_len"] != nil {
		t.Errorf("maxLength 0 is not: %v", g)
	}
	bad := map[string]any{"name": "t", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{
		"l": map[string]any{"type": "array", "items": map[string]any{"allOf": []any{map[string]any{"allOf": []any{map[string]any{"required": 5.0}}}}}},
	}}}
	if _, err := McpDraftActionSchema([]any{bad}, map[string]any{"site": "s", "aud": "a", "version": "1"}); err == nil {
		t.Error("an array whose items schema cannot be flattened is an error")
	}
}

func p6xDraft() map[string]any {
	return map[string]any{"v": 1.0, "verbs": []any{map[string]any{"verb": "v", "reversibility": "irreversible", "params": map[string]any{"p": "str"}}}}
}

func TestP6xMcpApplyDecisionsDoesNotTouchTheDraft(t *testing.T) {
	draft := p6xDraft()
	out, err := McpApplySchemaDecisions(draft, map[string]any{"verbs": map[string]any{"v": map[string]any{"reversibility": "reversible"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := out["verbs"].([]any)[0].(map[string]any)["reversibility"]; got != "reversible" {
		t.Errorf("the result carries the decision: %v", got)
	}
	if got := draft["verbs"].([]any)[0].(map[string]any)["reversibility"]; got != "irreversible" {
		t.Errorf("the draft is not modified: %v", got)
	}
}

func TestP6xMcpApplyDecisionsRefusals(t *testing.T) {
	out, err := McpApplySchemaDecisions("x", map[string]any{"verbs": map[string]any{}})
	if out != nil || err == nil || err.Error() != "applySchemaDecisions: the draft must be an object" {
		t.Fatalf("%v %v", out, err)
	}
	// a parameter that is not an object takes no members, and that is not an error
	got, err := McpApplySchemaDecisions(p6xDraft(), map[string]any{"verbs": map[string]any{"v": map[string]any{"params": map[string]any{"p": map[string]any{"x": 1.0}}}}})
	if err != nil || got == nil {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP6xMcpConformToolCallRefusesAMalformedSchema(t *testing.T) {
	got, err := McpConformToolCall("x", "t", nil)
	if got != nil || err == nil || err.Error() != "verbOfTool: the schema must be an object" {
		t.Fatalf("%v %v", got, err)
	}
}
