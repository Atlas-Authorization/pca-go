package pca

import (
	"reflect"
	"strings"
	"testing"
)

func TestN8yYamlBareCarriageReturnPosition(t *testing.T) {
	_, err := yamlParseDocument("a: 1\rb: 2\r", false)
	le := ydKillLoadErr(t, err)
	if le.Line != 1 || le.Column != 1 || !strings.Contains(le.Message, "carriage return") {
		t.Fatalf("got %+v", le)
	}
}

func TestN8yYamlUnknownEscapeIsNotRetried(t *testing.T) {
	_, err := yamlParseDocument("a: \"\\q\"\n", true)
	le := ydKillLoadErr(t, err)
	if !strings.Contains(le.Message, "unknown escape") {
		t.Fatalf("got %+v", le)
	}
}

func TestN8yYamlSlashEscapeCommentStart(t *testing.T) {
	for _, in := range []string{"a: 1 # \"x\\/y\"\n", "a: 1\t# \"x\\/y\"\n", "a: 1\n# \"x\\/y\"\n"} {
		if got := ydSlashEscapes(in); got != in {
			t.Errorf("%q: a comment is left alone, got %q", in, got)
		}
	}
}

func TestN8yYamlSlashEscapeTrailingBackslash(t *testing.T) {
	if got := ydSlashEscapes("\"a\\"); got != "\"a\\" {
		t.Fatalf("got %q", got)
	}
}

func TestN8yYamlJSONSurrogateBoundaries(t *testing.T) {
	for in, want := range map[string]string{"\"\\uD800\\uDC00\"": "\U00010000", "\"\\uDBFF\\uDFFF\"": "\U0010FFFF"} {
		n, err := yamlParseJSON(in)
		if err != nil || n.value != want {
			t.Errorf("%q: got %q %v want %q", in, n.value, err, want)
		}
	}
}

func TestN8yYamlJSONTruncatedInput(t *testing.T) {
	for in, want := range map[string]string{"1e": "Exponent part is missing a number", "1e+": "Exponent part is missing a number", "[": "Unexpected end of JSON input"} {
		_, err := yamlParseJSON(in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v want %q", in, err, want)
		}
	}
}

func TestN8yYamlToValueDuplicateKeyOrder(t *testing.T) {
	k := func(s string) *ydNode { return &ydNode{kind: "scalar", value: s} }
	v := func(s string) *ydNode { return &ydNode{kind: "scalar", value: s} }
	n := &ydNode{kind: "map", items: []*ydNode{k("b"), v("1"), k("a"), v("2"), k("b"), v("3")}}
	out, err := yamlToValue(n)
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["b"] != "3" || m["a"] != "2" {
		t.Fatalf("last value wins: %v", m)
	}
	if got := jsKeys(m); !reflect.DeepEqual(got, []string{"b", "a"}) {
		t.Fatalf("a repeated key keeps its first place: %v", got)
	}
}

func TestN8yYamlAttachPositionsErrorWithoutIndex(t *testing.T) {
	res := map[string]any{
		"errors": []any{map[string]any{"message": "m"}},
		"locs":   map[string]any{},
		"defs":   []any{map[string]any{"verb": "a"}},
	}
	yamlAttachPositions(res, []yamlPos{{line: 3, col: 4, params: map[string][2]int{}}})
	if _, has := res["locs"].(map[string]any)["a"]; !has {
		t.Fatalf("an error without an index fails no entry: %v", res["locs"])
	}
	em := res["errors"].([]any)[0].(map[string]any)
	if em["line"] != 1 || em["column"] != 1 {
		t.Fatalf("got %v", em)
	}
}
