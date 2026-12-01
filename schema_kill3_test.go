package pca

import (
	"reflect"
	"testing"
)

func n7ySchemaErrors(t *testing.T, schema, value any) []any {
	t.Helper()
	r, err := SchemaValidate(schema, value)
	if err != nil {
		t.Fatal(err)
	}
	errs, ok := r["errors"].([]any)
	if !ok {
		t.Fatalf("errors is %T", r["errors"])
	}
	return errs
}

func TestN7ySchemaTypeOfNames(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{{struct{}{}, "object"}, {2.0, "integer"}, {1.5, "number"}, {nil, "null"}, {"s", "string"}, {true, "boolean"}, {[]any{}, "array"}, {map[string]any{}, "object"}} {
		if got := schemaTypeOf(c.v); got != c.want {
			t.Errorf("%#v: got %q want %q", c.v, got, c.want)
		}
	}
}

// An unknown type name matches nothing.
func TestN7ySchemaUnknownTypeNameMatchesNothing(t *testing.T) {
	got := n7ySchemaErrors(t, map[string]any{"type": "foo"}, 1.0)
	if !reflect.DeepEqual(got, []any{"(root): expected type foo, got integer"}) {
		t.Fatalf("got %v", got)
	}
}

// An object or array in an enum never equals the value, even a structurally identical one (JavaScript identity).
func TestN7ySchemaEnumObjectsNeverMatch(t *testing.T) {
	enum := []any{map[string]any{"a": 1.0}, []any{1.0}}
	for _, v := range []any{map[string]any{"a": 1.0}, []any{1.0}} {
		got := n7ySchemaErrors(t, map[string]any{"enum": enum}, v)
		if !reflect.DeepEqual(got, []any{`(root): value is not one of [{"a":1}, [1]]`}) {
			t.Fatalf("got %v", got)
		}
	}
}

func TestN7ySchemaEnumListsFalseByName(t *testing.T) {
	got := n7ySchemaErrors(t, map[string]any{"enum": []any{false, true}}, "x")
	if !reflect.DeepEqual(got, []any{"(root): value is not one of [false, true]"}) {
		t.Fatalf("got %v", got)
	}
}

// A null schema node is an error, at the root and nested.
func TestN7ySchemaNullNodeIsAnError(t *testing.T) {
	r, err := SchemaValidate(nil, 1.0)
	if err == nil || err.Error() != "schema node is null" || r != nil {
		t.Fatalf("root: %v %v", r, err)
	}
	r, err = SchemaValidate(map[string]any{"properties": map[string]any{"a": nil}}, map[string]any{"a": 1.0})
	if err == nil || err.Error() != "schema node is null" || r != nil {
		t.Fatalf("nested: %v %v", r, err)
	}
}

// A falsy `items` constrains nothing, even a null one.
func TestN7ySchemaFalsyItemsConstrainNothing(t *testing.T) {
	for _, items := range []any{nil, false, 0.0, ""} {
		r, err := SchemaValidate(map[string]any{"items": items}, []any{1.0})
		if err != nil || r["valid"] != true {
			t.Fatalf("items %#v: %v %v", items, r, err)
		}
	}
}
