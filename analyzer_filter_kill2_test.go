package pca

import (
	"reflect"
	"testing"
)

func n7zFilter(preds, vetoes, tighten []any, include string) map[string]any {
	pol := map[string]any{"predicates": preds, "vetoes": vetoes, "tighten": tighten}
	return anlToFilter(map[string]any{"decision": "allow", "policy": pol},
		map[string]any{"columns": l12Cols, "dialect": "sqlite", "include": include})
}

func n7zSame(t *testing.T, name string, got, want map[string]any) {
	t.Helper()
	if got["ok"] != true || want["ok"] != true || got["sql"] != want["sql"] || !reflect.DeepEqual(got["params"], want["params"]) {
		t.Errorf("%s: got %v %v, want %v %v", name, got["sql"], got["params"], want["sql"], want["params"])
	}
}

// A deny veto always gates; an approval veto gates the autonomous set only, never the admitted set.
func TestN7zFilterVetoKindAndInclude(t *testing.T) {
	preds := []any{map[string]any{"resource": "*"}}
	veto := func(kind string) []any {
		return []any{map[string]any{"kind": kind, "when": map[string]any{"resource": "r1"}}}
	}
	base := n7zFilter(preds, []any{}, []any{}, "autonomous")
	ref := n7zFilter(preds, veto("deny"), []any{}, "autonomous")
	if base["sql"] == ref["sql"] {
		t.Fatalf("a deny veto must change the filter: %v", ref["sql"])
	}
	n7zSame(t, "deny admitted", n7zFilter(preds, veto("deny"), []any{}, "admitted"), ref)
	n7zSame(t, "approval autonomous", n7zFilter(preds, veto("approval"), []any{}, "autonomous"), ref)
	n7zSame(t, "approval admitted", n7zFilter(preds, veto("approval"), []any{}, "admitted"), base)
}

// A tighten rule gates when it denies, or always for the autonomous set; an approval tighten leaves the admitted set alone.
func TestN7zFilterTightenSignalAndInclude(t *testing.T) {
	preds := []any{map[string]any{"resource": "*"}}
	tighten := func(signal string) []any {
		return []any{map[string]any{"signal": signal, "when": l12Leaf("eq", "x")}}
	}
	base := n7zFilter(preds, []any{}, []any{}, "autonomous")
	ref := n7zFilter(preds, []any{}, tighten("deny"), "autonomous")
	if base["sql"] == ref["sql"] {
		t.Fatalf("a deny tighten must change the filter: %v", ref["sql"])
	}
	n7zSame(t, "deny admitted", n7zFilter(preds, []any{}, tighten("deny"), "admitted"), ref)
	n7zSame(t, "approval autonomous", n7zFilter(preds, []any{}, tighten("approval"), "autonomous"), ref)
	n7zSame(t, "approval admitted", n7zFilter(preds, []any{}, tighten("approval"), "admitted"), base)
}

func TestN7zFilterRefusesAPolicyThatIsNotAnObject(t *testing.T) {
	out := anlToFilter(map[string]any{"decision": "allow", "policy": "x"}, map[string]any{"columns": l12Cols})
	l12WantReason(t, out, "filter compilation error")
}

func TestN7zTypeofNames(t *testing.T) {
	if got := anlTypeof(anlUndef); got != "undefined" {
		t.Errorf("undefined: %q", got)
	}
	if got := anlTypeof(map[string]any{}); got != "object" {
		t.Errorf("object: %q", got)
	}
	if got := anlTypeof(nil); got != "object" {
		t.Errorf("null: %q", got)
	}
}

func TestN7zOrd2StrictGreater(t *testing.T) {
	if anlOrd2("gt", 5.0, 5.0) || !anlOrd2("gte", 5.0, 5.0) || !anlOrd2("gt", 6.0, 5.0) || anlOrd2("gt", 4.0, 5.0) {
		t.Fatal("gt must be strict and gte inclusive")
	}
}

func n7zUField(op string, v any) map[string]any {
	return map[string]any{"type": "field", "field": "c", "operator": op, "value": v}
}

func n7zUComp(op string, v ...any) map[string]any {
	return map[string]any{"type": "compound", "operator": op, "value": append([]any{}, v...)}
}

func n7zNot(x map[string]any) map[string]any { return map[string]any{"t": "not", "x": x} }

// The UCAST of a negated node, case by case.
func TestN7zUcastOfNegations(t *testing.T) {
	cmp := map[string]any{"t": "cmp", "col": "c", "op": "eq", "v": "x"}
	vs := []any{"a", "b"}
	nn := n7zUField("ne", nil)
	cases := []struct {
		name string
		in   map[string]any
		want map[string]any
	}{
		{"not true", n7zNot(map[string]any{"t": "true"}), n7zUComp("or")},
		{"not false", n7zNot(map[string]any{"t": "false"}), n7zUComp("and")},
		{"not cmp", n7zNot(cmp), n7zUComp("and", nn, n7zUField("ne", "x"))},
		{"not in", n7zNot(map[string]any{"t": "in", "col": "c", "vs": vs}), n7zUComp("and", nn, n7zUField("nin", vs))},
		{"not nin", n7zNot(map[string]any{"t": "in", "col": "c", "vs": vs, "neg": true}), n7zUField("in", vs)},
		{"not prefix", n7zNot(map[string]any{"t": "prefix", "col": "c", "prefix": "p"}), n7zUComp("and", nn, n7zUComp("not", n7zUField("startswith", "p")))},
		{"not isNull", n7zNot(map[string]any{"t": "null", "col": "c", "isNull": true}), nn},
		{"not notNull", n7zNot(map[string]any{"t": "null", "col": "c", "isNull": false}), n7zUField("eq", nil)},
		{"not not", n7zNot(n7zNot(cmp)), n7zUField("eq", "x")},
		{"not coalesce true", n7zNot(map[string]any{"t": "coalesce", "x": cmp, "def": true}), n7zUComp("and", nn, n7zUField("ne", "x"))},
		{"not coalesce false", n7zNot(map[string]any{"t": "coalesce", "x": cmp, "def": false}), n7zUComp("not", n7zUField("eq", "x"))},
	}
	for _, c := range cases {
		if got := anlToUcast(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestN7zUcastRefusesNonObjects(t *testing.T) {
	if msg := l12Thrown(t, func() { anlToUcast("x") }); msg != "expression is not an object" {
		t.Errorf("anlToUcast: %q", msg)
	}
	if msg := l12Thrown(t, func() { anlEvalUcast("x", nil) }); msg != "node is not an object" {
		t.Errorf("anlEvalUcast: %q", msg)
	}
}

func TestN7zEvalUcastObjectOrderingAndInMiss(t *testing.T) {
	row := map[string]any{"c": map[string]any{}}
	if anlEvalUcast(n7zUField("lt", map[string]any{}), row) {
		t.Error("objects are not ordered")
	}
	if anlEvalUcast(n7zUField("in", []any{"x"}), map[string]any{"c": "z"}) {
		t.Error("a value outside the list is not in it")
	}
	if !anlEvalUcast(n7zUField("in", []any{"x", "z"}), map[string]any{"c": "z"}) {
		t.Error("a listed value is in it")
	}
}
