package pca

import (
	"errors"
	"math"
	"reflect"
	"sort"
	"testing"
)

func TestRenderFlattenKill(t *testing.T) {
	n := func(f float64) any { return jsNumber(f) }
	out, order, err := renderFlatten(map[string]any{"a": n(1), "b": map[string]any{"c": n(2), "d": map[string]any{"e": n(3)}}, "f": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"a": n(1), "b.c": n(2), "b.d.e": n(3), "f": map[string]any{}}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("%v", out)
	}
	sorted := append([]string{}, order...)
	sort.Strings(sorted)
	if !reflect.DeepEqual(sorted, []string{"a", "b.c", "b.d.e", "f"}) || len(order) != 4 {
		t.Fatalf("%v", order)
	}
	// nesting stops at the maximum path depth and keeps the rest as a value
	out, _, err = renderFlatten(map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": n(1)}}}})
	if err != nil || !reflect.DeepEqual(out, map[string]any{"a.b.c": map[string]any{"d": n(1)}}) {
		t.Fatalf("%v %v", out, err)
	}
	for name, p := range map[string]map[string]any{
		"top level": {"a.b": n(1)},
		"nested":    {"a": map[string]any{"b.c": n(1)}},
		"deep":      {"a": map[string]any{"b": map[string]any{"c.d": n(1)}}},
	} {
		out, order, err := renderFlatten(p)
		var ce *CodedError
		if out != nil || order != nil || !errors.As(err, &ce) || ce.Code != "render_bad_params" {
			t.Fatalf("%s: %v %v %v", name, out, order, err)
		}
	}
	_, _, err = renderFlatten(map[string]any{"a": map[string]any{"b.c": n(1)}})
	if err == nil || err.Error() != "the parameter key 'b.c' contains a dot" {
		t.Fatalf("%v", err)
	}
}

func TestRenderLeafAndValueOK(t *testing.T) {
	n := func(f float64) any { return jsNumber(f) }
	lone := "\xed\xa0\x80"
	for _, c := range []struct {
		v    any
		want bool
	}{
		{"ok", true}, {lone, false}, {true, true}, {false, true}, {n(5), true}, {n(1.5), false}, {n(9007199254740992), false}, {nil, false}, {map[string]any{}, false},
		{[]any{}, true}, {[]any{"a", n(1), true}, true}, {[]any{"a", lone}, false}, {[]any{[]any{n(1.5)}}, false}, {[]any{[]any{n(1)}}, true},
		{math.Copysign(0, -1), false}, {n(0), true},
	} {
		if got := renderLeaf(c.v); got != c.want {
			t.Fatalf("renderLeaf(%v) = %v", c.v, got)
		}
	}
	for _, c := range []struct {
		typ  string
		v    any
		want bool
	}{
		{"integer", n(3), true}, {"integer", n(3.5), false}, {"duration", n(3), true}, {"duration", "3", false},
		{"boolean", true, true}, {"boolean", "true", false}, {"boolean", n(1), false},
		{"string", "s", true}, {"string", lone, false}, {"string", n(1), false}, {"date", "2020-01-01", true}, {"datetime", lone, false}, {"object_ref", "o", true},
		{"set", []any{"a"}, true}, {"array", []any{"a", lone}, false}, {"set", "a", false}, {"array", []any{}, true}, {"array", []any{n(1.5)}, false},
		{"other", "x", false},
	} {
		if got := actionsRenderValueOK(c.typ, c.v); got != c.want {
			t.Fatalf("actionsRenderValueOK(%s,%v) = %v", c.typ, c.v, got)
		}
	}
}
