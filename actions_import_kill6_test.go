package pca

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// A text source whose UTF-16 length times three is over the limit but whose UTF-8 size fits is accepted.
func TestP6xImportTextSizeAsciiUnderLimit(t *testing.T) {
	if err := l12bCatch(func() { aimTextSizeCheck(strings.Repeat("a", 10), n8yImportLimits(20)) }); err != nil {
		t.Fatalf("10 bytes fit a limit of 20: %v", err)
	}
}

// now of 0 is allowed; a negative now is refused.
func TestP6xImportNowZeroAndNegative(t *testing.T) {
	c := aimNewCtx("jsonschema", map[string]any{}, map[string]any{"ns": "api", "now": json.Number("0")})
	if c.source.ImportedAt != json.Number("0") {
		t.Fatalf("imported_at %v", c.source.ImportedAt)
	}
	c = aimNewCtx("jsonschema", map[string]any{}, map[string]any{"ns": "api", "now": json.Number("7")})
	if c.source.ImportedAt != json.Number("7") {
		t.Fatalf("imported_at %v", c.source.ImportedAt)
	}
	err := l12bCatch(func() {
		aimNewCtx("jsonschema", map[string]any{}, map[string]any{"ns": "api", "now": json.Number("-1")})
	})
	l12bCoded(t, err, "bad_opts", "now must be a non-negative integer")
}

// A note's location is kept up to 200 bytes.
func TestP6xImportTodoWhereClip(t *testing.T) {
	c := &aimCtx{}
	aimAddTodo(c, strings.Repeat("w", 201), "c", "m")
	if got := len(c.todo[0].Where); got != 200 {
		t.Fatalf("where is %d bytes", got)
	}
	aimAddTodo(c, strings.Repeat("w", 200), "c", "m")
	if got := len(c.todo[1].Where); got != 200 {
		t.Fatalf("where is %d bytes", got)
	}
}

// A string spreads into its indexed one-character members.
func TestP6xImportSpreadObjString(t *testing.T) {
	got := aimSpreadObj("ab")
	if !reflect.DeepEqual(got, map[string]any{"0": "a", "1": "b"}) {
		t.Fatalf("got %v", got)
	}
}

// A malformed escape is not decoded: the raw segment stays.
func TestP6xImportDecodeURIComponentBadHex(t *testing.T) {
	if got := aimDecodeURIComponent("%zz"); got != "%zz" {
		t.Fatalf("got %q", got)
	}
	if got := aimDecodeURIComponent("a%4"); got != "a%4" {
		t.Fatalf("got %q", got)
	}
}

// A string with no lone surrogate comes back byte for byte, even when it holds invalid UTF-8; two low surrogates in a row are both lone.
func TestP6xImportStripLoneUntouchedAndLowLow(t *testing.T) {
	if got := aimStripLone("a\xffb"); got != "a\xffb" {
		t.Fatalf("got %q", got)
	}
	if got := aimStripLone("\xed\xb0\x80\xed\xb0\x80"); got != "" {
		t.Fatalf("got %q", got)
	}
}

// A long segment keeps 27 characters and four digest characters; every digit and letter of the digest counts.
func TestP6xImportSegDigest(t *testing.T) {
	for suffix, want := range map[string]string{"0": "c9r8", "4": "z9cc", "40": "bzpe"} {
		in := strings.Repeat("a", 33) + suffix
		if got := aimSeg([]string{in}); got != strings.Repeat("a", 27)+"_"+want {
			t.Errorf("%s: got %q", suffix, got)
		}
	}
}

// A part with no word characters is not a part.
func TestP6xImportVerbOfEmptyPart(t *testing.T) {
	if got := aimVerbOf("n", "user.!!!"); got != "n.user" {
		t.Fatalf("got %q", got)
	}
}

// A raw name with no word characters has no alias.
func TestP6xImportAliasOfNone(t *testing.T) {
	if a, ok := aimAliasOf("", "n.x"); a != "" || ok {
		t.Fatalf("got %q %v", a, ok)
	}
	if a, ok := aimAliasOf("fooBar", "n.x"); a != "foo_bar" || !ok {
		t.Fatalf("got %q %v", a, ok)
	}
}

// Only the last free suffix below the cap is used.
func TestP6xImportUniqueVerbLastSuffix(t *testing.T) {
	c := l12bCtx()
	verb := "api.get"
	c.verbs[verb] = true
	for n := 2; n < 99_999; n++ {
		c.verbs[verb+"_"+strconv.Itoa(n)] = true
	}
	if got := aimUniqueVerb(c, verb, "w"); got != "api.get_99999" {
		t.Fatalf("got %q", got)
	}
}

// A union of enums merges, de-duplicated and in order; a union holding a non-string enum is not representable.
func TestP6xImportResolveSchemaEnumUnion(t *testing.T) {
	c := l12bCtx()
	got := aimResolveSchema(map[string]any{"anyOf": []any{
		map[string]any{"enum": []any{"a", "b"}}, map[string]any{"enum": []any{"b", "c"}}, map[string]any{"const": "a"},
	}}, c, aimNewBudget(c), "w", nil, 0)
	if got["type"] != "string" || !reflect.DeepEqual(got["enum"], []any{"a", "b", "c"}) || len(c.todo) != 0 {
		t.Fatalf("got %v todo %v", got, c.todo)
	}
	c = l12bCtx()
	got = aimResolveSchema(map[string]any{"oneOf": []any{
		map[string]any{"enum": []any{"a", json.Number("5")}}, map[string]any{"const": "b"},
	}}, c, aimNewBudget(c), "w", nil, 0)
	if _, has := got["enum"]; has {
		t.Fatalf("got %v", got)
	}
	td := l12bTodos(c, "union")
	if len(td) != 1 || td[0].Message != "a union of 2 schemas has no representation (declared string; refine or drop)" {
		t.Fatalf("todo: %v", c.todo)
	}
}

// An allOf that is not a list is left in the schema.
func TestP6xImportResolveSchemaAllOfNotList(t *testing.T) {
	c := l12bCtx()
	got := aimResolveSchema(map[string]any{"type": "string", "allOf": "x"}, c, aimNewBudget(c), "w", nil, 0)
	if got["allOf"] != "x" || got["type"] != "string" {
		t.Fatalf("got %v", got)
	}
}

// An enum entry may be 256 bytes, not 257.
func TestP6xImportEnumStrsEntryLength(t *testing.T) {
	if got := aimEnumStrs([]any{strings.Repeat("a", 256)}); len(got) != 1 {
		t.Fatalf("a 256 byte value is allowed: %v", got)
	}
	if got := aimEnumStrs([]any{strings.Repeat("a", 257)}); got != nil {
		t.Fatalf("a 257 byte value is refused")
	}
}

// The first type that is not null wins.
func TestP6xImportFirstNonNull(t *testing.T) {
	v, ok := aimFirstNonNull(map[string]any{"type": []any{"null", "string"}})
	if v != "string" || !ok {
		t.Fatalf("got %v %v", v, ok)
	}
	v, ok = aimFirstNonNull(map[string]any{"type": []any{"null"}})
	if v != nil || ok {
		t.Fatalf("got %v %v", v, ok)
	}
}

// Integer bounds that cross are dropped; equal bounds are kept.
func TestP6xImportLeafIntegerBounds(t *testing.T) {
	p, _ := n8yLeaf(map[string]any{"type": "integer", "minimum": json.Number("5"), "maximum": json.Number("4")})
	if _, has := p["min"]; has {
		t.Fatalf("crossed: %v", p)
	}
	if _, has := p["max"]; has {
		t.Fatalf("crossed: %v", p)
	}
	p, _ = n8yLeaf(map[string]any{"type": "integer", "minimum": json.Number("4"), "maximum": json.Number("4")})
	if p["min"] != json.Number("4") || p["max"] != json.Number("4") {
		t.Fatalf("equal: %v", p)
	}
}

// Array item counts: a crossed pair is dropped, an equal pair kept, a negative max ignored.
func TestP6xImportLeafArrayItemBounds(t *testing.T) {
	p, _ := n8yLeaf(map[string]any{"type": "array", "minItems": json.Number("5"), "maxItems": json.Number("2")})
	if _, has := p["min_items"]; has {
		t.Fatalf("crossed: %v", p)
	}
	if _, has := p["max_items"]; has {
		t.Fatalf("crossed: %v", p)
	}
	p, _ = n8yLeaf(map[string]any{"type": "array", "minItems": json.Number("2"), "maxItems": json.Number("2")})
	if p["min_items"] != json.Number("2") || p["max_items"] != json.Number("2") {
		t.Fatalf("equal: %v", p)
	}
	p, _ = n8yLeaf(map[string]any{"type": "array", "maxItems": json.Number("-1")})
	if _, has := p["max_items"]; has {
		t.Fatalf("a negative maximum is ignored: %v", p)
	}
	p, _ = n8yLeaf(map[string]any{"type": "array", "minItems": json.Number("0"), "maxItems": json.Number("-1")})
	if p["min_items"] != json.Number("0") {
		t.Fatalf("the minimum stays when the maximum is ignored: %v", p)
	}
}

// An undeclared array item type is named up to 40 bytes.
func TestP6xImportLeafArrayItemTypeClip(t *testing.T) {
	_, c := n8yLeaf(map[string]any{"type": "array", "items": map[string]any{"type": strings.Repeat("x", 50)}})
	td := l12bTodos(c, "array_items")
	if len(td) != 1 || td[0].Message != "array items of type '"+strings.Repeat("x", 40)+"' are not declared (items left open)" {
		t.Fatalf("todo: %v", c.todo)
	}
}

// Reserved names are dropped with a note and do not stop the later parameters.
func TestP6xImportFlattenReserved(t *testing.T) {
	c := l12bCtx()
	out := map[string]any{}
	str := map[string]any{"type": "string"}
	aimFlattenObject(map[string]any{"properties": map[string]any{"__proto__": str, "a": str, "constructor": str, "prototype": str}}, c, aimNewBudget(c), "w", out, nil, true)
	if len(out) != 1 || out["a"] == nil {
		t.Fatalf("out: %v", out)
	}
	td := l12bTodos(c, "skipped_param")
	if len(td) != 3 || td[0].Message != "parameter name '__proto__' is reserved; dropped" || td[1].Message != "parameter name 'constructor' is reserved; dropped" ||
		td[2].Message != "parameter name 'prototype' is reserved; dropped" {
		t.Fatalf("todo: %v", c.todo)
	}
}

// A parameter that is a path prefix of another, or has another as its prefix, collides.
func TestP6xImportFlattenPrefixCollision(t *testing.T) {
	str := map[string]any{"type": "string"}
	obj := map[string]any{"type": "object", "properties": map[string]any{"c": str}}
	for name, props := range map[string]map[string]any{
		"object first": {"a-b": obj, "a_b": str},
		"leaf first":   {"a-b": str, "a_b": obj},
	} {
		c := l12bCtx()
		out := map[string]any{}
		aimFlattenObject(map[string]any{"properties": props}, c, aimNewBudget(c), "w", out, nil, true)
		if len(out) != 1 {
			t.Errorf("%s: out %v", name, out)
		}
		if td := l12bTodos(c, "skipped_param"); len(td) != 1 {
			t.Errorf("%s: todo %v", name, c.todo)
		}
	}
}
