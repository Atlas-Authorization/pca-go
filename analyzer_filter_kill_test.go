package pca

import (
	"reflect"
	"testing"
)

var l12Cols = map[string]any{"a": "col_a", "action.resource": "res"}

func l12Leaf(op string, v any) map[string]any {
	return map[string]any{"field": "a", "op": op, "value": v}
}

func l12Compile(preds, vetoes []any) map[string]any {
	pol := map[string]any{"predicates": preds, "vetoes": vetoes, "tighten": []any{}}
	return anlToFilter(map[string]any{"decision": "allow", "policy": pol},
		map[string]any{"columns": l12Cols, "dialect": "sqlite"})
}

func l12Where(conds ...any) map[string]any {
	return l12Compile([]any{map[string]any{"resource": "*", "where": conds}}, []any{})
}

func l12WantSQL(t *testing.T, out map[string]any, sql string, params []any) {
	t.Helper()
	if out["ok"] != true || out["sql"] != sql {
		t.Fatalf("got %v, want sql %q", out, sql)
	}
	if params == nil {
		params = []any{}
	}
	if !reflect.DeepEqual(out["params"], params) {
		t.Fatalf("params %v, want %v", out["params"], params)
	}
}

func l12WantReason(t *testing.T, out map[string]any, reason string) {
	t.Helper()
	if out["ok"] != false || out["reason"] != reason {
		t.Fatalf("got %v, want reason %q", out, reason)
	}
}

func l12Thrown(t *testing.T, f func()) (msg string) {
	t.Helper()
	defer func() {
		r := recover()
		th, ok := r.(*anlThrow)
		if !ok {
			t.Errorf("panic %v is not a reference throw", r)
			return
		}
		msg = th.msg
	}()
	f()
	return ""
}

func TestL12FilterCompileShapes(t *testing.T) {
	out := l12Compile([]any{}, []any{})
	l12WantSQL(t, out, "FALSE", nil)
	if !reflect.DeepEqual(out["expr"], map[string]any{"t": "false"}) {
		t.Fatalf("expr %v", out["expr"])
	}
	l12WantSQL(t, l12Where(map[string]any{"not": l12Leaf("eq", "x")}), "(TRUE AND NOT (col_a = ?))", []any{"x"})
	l12WantSQL(t, l12Where(l12Leaf("in", []any{"x", "y"})), "(TRUE AND col_a IN (?, ?))", []any{"x", "y"})
	l12WantSQL(t, l12Where(l12Leaf("nin", []any{"x"})), "(TRUE AND col_a NOT IN (?))", []any{"x"})
	l12WantSQL(t, l12Where(l12Leaf("prefix", "a%b_!")), "(TRUE AND col_a LIKE ? ESCAPE '!')", []any{"a!%b!_!!%"})
	l12WantSQL(t, l12Where(l12Leaf("prefix", "")), "(TRUE AND col_a LIKE ? ESCAPE '!')", []any{"%"})
	l12WantSQL(t, l12Where(l12Leaf("exists", true)), "(TRUE AND col_a IS NOT NULL)", nil)
	l12WantSQL(t, l12Where(l12Leaf("exists", false)), "(TRUE AND col_a IS NULL)", nil)
}

func TestL12FilterUnsupportedReasons(t *testing.T) {
	l12WantReason(t, l12Where(map[string]any{"all_of": []any{}}), "empty condition group")
	l12WantReason(t, l12Where(map[string]any{"op": "eq"}), "malformed condition")
	l12WantReason(t, l12Where("x"), "malformed condition")
	l12WantReason(t, l12Where(l12Leaf("eq", []any{})), "eq against a non-scalar")
	l12WantReason(t, l12Where(l12Leaf("ne", map[string]any{})), "ne against a non-scalar")
	l12WantReason(t, l12Where(l12Leaf("in", "x")), "in needs a non-empty list of scalars")
	l12WantReason(t, l12Where(l12Leaf("in", []any{})), "in needs a non-empty list of scalars")
	l12WantReason(t, l12Where(l12Leaf("nin", []any{[]any{1.0}})), "nin needs a non-empty list of scalars")
	l12WantReason(t, l12Where(l12Leaf("prefix", 5.0)), "prefix needs a string")
	l12WantReason(t, l12Where(l12Leaf("foo", "x")), "operator 'foo' has no exact SQL form")
	l12WantReason(t, l12Compile([]any{map[string]any{"resource": 5.0}}, []any{}), "filter compilation error")
}

func TestL12FilterVetoes(t *testing.T) {
	preds := []any{map[string]any{"resource": "*"}}
	veto := map[string]any{"kind": "deny", "when": map[string]any{"resource": "r1"}}
	l12WantSQL(t, l12Compile(preds, []any{veto}), "(TRUE AND NOT (COALESCE(res = ?, TRUE)))", []any{"r1"})
	veto2 := map[string]any{"kind": "deny", "when": map[string]any{"where": []any{l12Leaf("eq", "x")}},
		"unless": []any{l12Leaf("eq", "y")}}
	l12WantSQL(t, l12Compile(preds, []any{veto2}),
		"(TRUE AND NOT ((COALESCE(col_a = ?, TRUE) AND NOT (COALESCE(col_a = ?, FALSE)))))", []any{"x", "y"})
}

func TestL12EvalFilterThreeValued(t *testing.T) {
	missing := map[string]any{"t": "cmp", "col": "c", "op": "eq", "v": "x"}
	row := map[string]any{}
	obj := map[string]any{"t": "cmp", "col": "c", "op": "lte", "v": map[string]any{}}
	if got := anlEvalFilter(obj, map[string]any{"c": map[string]any{}}); got != false {
		t.Fatalf("object ordering %v", got)
	}
	and := map[string]any{"t": "and", "xs": []any{missing, map[string]any{"t": "true"}}}
	if got := anlEvalFilter(and, row); got != nil {
		t.Fatalf("and with unknown %v", got)
	}
	if got := anlEvalFilter(map[string]any{"t": "not", "x": missing}, row); got != nil {
		t.Fatalf("not unknown %v", got)
	}
	if msg := l12Thrown(t, func() { anlEvalFilter("x", nil) }); msg != "expression is not an object" {
		t.Fatalf("msg %q", msg)
	}
}

func TestL12UcastShapes(t *testing.T) {
	cmp := map[string]any{"t": "cmp", "col": "c", "op": "eq", "v": "x"}
	u := anlToUcast(map[string]any{"t": "and", "xs": []any{cmp, map[string]any{"t": "false"}}})
	if u["operator"] != "or" || len(u["value"].([]any)) != 0 {
		t.Fatalf("and with false %v", u)
	}
	n := anlToUcast(map[string]any{"t": "not", "x": map[string]any{"t": "coalesce", "x": cmp, "def": false}})
	if n["operator"] != "not" {
		t.Fatalf("not coalesce %v", n)
	}
}

func TestL12EvalUcast(t *testing.T) {
	if msg := l12Thrown(t, func() {
		anlEvalUcast(map[string]any{"type": "compound", "operator": "not", "value": []any{}}, map[string]any{})
	}); msg != "cannot read properties of undefined" {
		t.Fatalf("msg %q", msg)
	}
	f := func(op string, v any) map[string]any {
		return map[string]any{"type": "field", "field": "c", "operator": op, "value": v}
	}
	if !anlEvalUcast(f("eq", "x"), map[string]any{"c": "x"}) {
		t.Fatal("eq must match")
	}
	if anlEvalUcast(f("nin", []any{}), map[string]any{}) {
		t.Fatal("a missing field matches nothing")
	}
}
