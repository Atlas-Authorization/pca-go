package pca

import (
	"reflect"
	"testing"
)

// A slot whose name is not a string is skipped (not grounded, not given) and the loop moves on to the next slot.
func TestK17xGoalLlmNonStringSlotNameIsSkippedNotFatal(t *testing.T) {
	ont := map[string]any{"types": []any{map[string]any{"id": "user", "id_prefix": "u_"}}, "templates": []any{
		map[string]any{"id": "t", "title": "T", "slots": []any{
			map[string]any{"name": goalNum(5), "kind": "id", "of": "user"},
			map[string]any{"name": "who", "kind": "id", "of": "user"}}}}}
	req := map[string]any{"principal": "p1", "text": "hello", "ontology": ont}
	complete := func(GoalPrompt) (string, error) {
		return `{"template":"t","slots":{"":5,"who":"zz"}}`, nil
	}
	d := goalLlmInterpreter("m", "f", complete, false, nil).interpret(req)
	want := []any{"who: not grounded in the principal's text", ": unknown slot ignored"}
	if got := anlReqList(anlGet(d, "notes")); !reflect.DeepEqual(got, want) {
		t.Fatalf("notes: %#v", got)
	}
}
