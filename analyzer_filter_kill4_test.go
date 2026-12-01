package pca

import (
	"reflect"
	"testing"
)

func TestP7xFilterGroupsOfOne(t *testing.T) {
	l12WantSQL(t, l12Where(map[string]any{"all_of": []any{l12Leaf("eq", "x")}}), "(TRUE AND col_a = ?)", []any{"x"})
	l12WantSQL(t, l12Where(map[string]any{"any_of": []any{l12Leaf("eq", "x")}}), "(TRUE AND col_a = ?)", []any{"x"})
	l12WantSQL(t, l12Where(map[string]any{"all_of": []any{l12Leaf("eq", "x"), l12Leaf("ne", "y")}}), "(TRUE AND (col_a = ? AND col_a <> ?))", []any{"x", "y"})
	l12WantSQL(t, l12Where(map[string]any{"any_of": []any{l12Leaf("eq", "x"), l12Leaf("ne", "y")}}), "(TRUE AND (col_a = ? OR col_a <> ?))", []any{"x", "y"})
	l12WantReason(t, l12Where(map[string]any{"any_of": []any{}}), "empty condition group")
	l12WantReason(t, l12Where(map[string]any{"any_of": []any{}, "all_of": []any{}}), "empty condition group")
}

func TestP7xFilterEmptyCombinators(t *testing.T) {
	if got := anlFAnd([]any{}); !reflect.DeepEqual(got, map[string]any{"t": "true"}) {
		t.Errorf("an empty conjunction is true: %v", got)
	}
	if got := anlFOr([]any{}); !reflect.DeepEqual(got, map[string]any{"t": "false"}) {
		t.Errorf("an empty disjunction is false: %v", got)
	}
	one := map[string]any{"t": "true"}
	if got := anlFAnd([]any{one}); !reflect.DeepEqual(got, one) {
		t.Errorf("a single conjunct is itself: %v", got)
	}
	if got := anlFOr([]any{one}); !reflect.DeepEqual(got, one) {
		t.Errorf("a single disjunct is itself: %v", got)
	}
}

func TestP7xFilterVetoOver(t *testing.T) {
	preds := []any{map[string]any{"resource": "*"}}
	veto := map[string]any{"kind": "deny", "when": map[string]any{"resource": "r1"},
		"over": map[string]any{"path": "a", "threshold": 10.0}}
	l12WantSQL(t, l12Compile(preds, []any{veto}),
		"(TRUE AND NOT ((COALESCE(res = ?, TRUE) AND (col_a IS NULL OR col_a < ? OR col_a > ?))))", []any{"r1", 0, 10.0})
}

func TestP7xFilterVetoUnlessIsIgnoredForApprovalAndWhenEmpty(t *testing.T) {
	preds := []any{map[string]any{"resource": "*"}}
	approval := map[string]any{"kind": "approval", "when": map[string]any{"resource": "r1"}, "unless": []any{l12Leaf("eq", "y")}}
	l12WantSQL(t, l12Compile(preds, []any{approval}), "(TRUE AND NOT (COALESCE(res = ?, TRUE)))", []any{"r1"})
	empty := map[string]any{"kind": "deny", "when": map[string]any{"resource": "r1"}, "unless": []any{}}
	l12WantSQL(t, l12Compile(preds, []any{empty}), "(TRUE AND NOT (COALESCE(res = ?, TRUE)))", []any{"r1"})
	noWhen := map[string]any{"kind": "deny", "when": map[string]any{}}
	l12WantSQL(t, l12Compile(preds, []any{noWhen}), "(TRUE AND NOT (TRUE))", nil)
}
