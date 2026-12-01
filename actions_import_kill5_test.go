package pca

import (
	"reflect"
	"strings"
	"testing"
)

// A text source is weighed in UTF-8 bytes: three-byte characters count three each, not two.
func TestK11xImportTextSizeCountsUTF8Bytes(t *testing.T) {
	s := strings.Repeat("\u20ac", 10)
	if err := l12bCatch(func() { aimTextSizeCheck(s, n8yImportLimits(30)) }); err != nil {
		t.Fatalf("30 bytes fit a limit of 30: %v", err)
	}
	err := l12bCatch(func() { aimTextSizeCheck(s, n8yImportLimits(25)) })
	l12bCoded(t, err, "import_limit", "the source is larger than 25 bytes")
}

// The source URI is kept up to 2048 bytes.
func TestK11xImportURIClipsAt2048(t *testing.T) {
	long := strings.Repeat("u", 2048)
	c := aimNewCtx("jsonschema", map[string]any{}, map[string]any{"ns": "api", "uri": long})
	if c.source.URI != long {
		t.Fatalf("a 2048 byte uri is kept whole, got %d bytes", len(c.source.URI))
	}
	c = aimNewCtx("jsonschema", map[string]any{}, map[string]any{"ns": "api", "uri": long + "u"})
	if len(c.source.URI) != 2048 {
		t.Fatalf("a longer uri is cut to 2048 bytes, got %d", len(c.source.URI))
	}
}

// An escape run that ends the text and is not valid UTF-8 leaves the whole text as it was.
func TestK11xImportDecodeURIComponentInvalidRunAtEnd(t *testing.T) {
	if got := aimDecodeURIComponent("a%FF"); got != "a%FF" {
		t.Fatalf("got %q", got)
	}
	if got := aimDecodeURIComponent("a%C3%A9"); got != "a\u00e9" {
		t.Fatalf("got %q", got)
	}
}

// U+0300 is the first combining mark and is dropped from a name.
func TestK11xImportTokensCombiningRangeStart(t *testing.T) {
	if got := strings.Join(aimTokensOf("a\u0300b"), "|"); got != "ab" {
		t.Fatalf("got %q", got)
	}
}

func TestK11xImportIsNullType(t *testing.T) {
	for _, c := range []struct {
		name string
		m    map[string]any
		want bool
	}{
		{"no type", map[string]any{}, false},
		{"null", map[string]any{"type": "null"}, true},
		{"string", map[string]any{"type": "string"}, false},
		{"empty list", map[string]any{"type": []any{}}, false},
		{"list of one null", map[string]any{"type": []any{"null"}}, true},
		{"list of nulls", map[string]any{"type": []any{"null", "null"}}, true},
		{"null then string", map[string]any{"type": []any{"null", "string"}}, false},
		{"string then null", map[string]any{"type": []any{"string", "null"}}, false},
		{"list of one string", map[string]any{"type": []any{"string"}}, false},
		{"not a string or list", map[string]any{"type": 5.0}, false},
	} {
		if got := aimIsNullType(c.m); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// A schema that is not an object resolves to an empty one and costs no budget.
func TestK11xImportResolveSchemaNonObject(t *testing.T) {
	c := l12bCtx()
	bud := aimNewBudget(c)
	left := bud.left
	got := aimResolveSchema("x", c, bud, "w", nil, 0)
	if got == nil || !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("got %#v", got)
	}
	if bud.left != left || len(c.todo) != 0 {
		t.Fatalf("budget %d -> %d, todo %v", left, bud.left, c.todo)
	}
}

// A cyclic reference is named up to 120 bytes.
func TestK11xImportResolveSchemaCyclicRefClip(t *testing.T) {
	c := l12bCtx()
	ref := "#/" + strings.Repeat("a", 118)
	aimResolveSchema(map[string]any{"$ref": ref}, c, aimNewBudget(c), "w", []string{ref}, 0)
	td := l12bTodos(c, "cyclic_ref")
	if len(td) != 1 || td[0].Message != "reference '"+ref+"' is cyclic (declared string; refine or drop)" {
		t.Fatalf("todo: %v", c.todo)
	}
	c = l12bCtx()
	long := ref + "bcd"
	aimResolveSchema(map[string]any{"$ref": long}, c, aimNewBudget(c), "w", []string{long}, 0)
	td = l12bTodos(c, "cyclic_ref")
	if len(td) != 1 || td[0].Message != "reference '"+long[:120]+"' is cyclic (declared string; refine or drop)" {
		t.Fatalf("todo: %v", c.todo)
	}
}

// A const becomes a one-value enum only when the schema has no enum of its own.
func TestK11xImportResolveSchemaConstKeepsEnum(t *testing.T) {
	c := l12bCtx()
	got := aimResolveSchema(map[string]any{"const": "a", "enum": []any{"a", "b"}}, c, aimNewBudget(c), "w", nil, 0)
	if e, _ := got["enum"].([]any); !reflect.DeepEqual(e, []any{"a", "b"}) {
		t.Fatalf("own enum kept: %v", got)
	}
	got = aimResolveSchema(map[string]any{"const": "a"}, c, aimNewBudget(c), "w", nil, 0)
	if e, _ := got["enum"].([]any); !reflect.DeepEqual(e, []any{"a"}) {
		t.Fatalf("const alone: %v", got)
	}
}

// A number with an integer format is an integer parameter; any other number has no exact type and is declared a string.
func TestK11xImportLeafNumberIntegerFormats(t *testing.T) {
	for format, want := range map[string]string{"int32": "integer", "int64": "integer", "float": "string", "": "string"} {
		c := l12bCtx()
		spec := map[string]any{"type": "number"}
		if format != "" {
			spec["format"] = format
		}
		p := aimLeafParam(spec, true, c, aimNewBudget(c), "w")
		if p["type"] != want {
			t.Errorf("number/%q: type %v, want %s", format, p["type"], want)
		}
	}
}
