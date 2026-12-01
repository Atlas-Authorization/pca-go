package pca

import (
	"reflect"
	"testing"
)

// The parameter paths a permit's conditions read: leaf fields, group members and negated conditions, each once and in reading order.
func TestN4xAnlParamPathsReadsGroupsAndNegations(t *testing.T) {
	p := map[string]any{"where": []any{
		map[string]any{"field": "action.params.a", "op": "lte", "value": 1.0},
		map[string]any{"all_of": []any{map[string]any{"field": "action.params.b"}, map[string]any{"field": "other.c"}}},
		map[string]any{"any_of": []any{map[string]any{"field": "action.params.c"}}},
		map[string]any{"not": map[string]any{"field": "action.params.d"}},
		map[string]any{"field": "action.params.a"},
		map[string]any{"field": "action.param"},
	}}
	want := []string{"action.params.a", "action.params.b", "action.params.c", "action.params.d"}
	if got := anlParamPaths(p); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if got := anlParamPaths(map[string]any{}); len(got) != 0 {
		t.Fatalf("no where: %v", got)
	}
}
