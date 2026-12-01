package pca

import (
	"fmt"
	"strings"
	"testing"
)

func TestP8xYamlSecondDocumentSyntaxErrorIsReported(t *testing.T) {
	_, err := yamlParseDocument("a: 1\n---\n- [\n", true)
	if err == nil || strings.Contains(err.Error(), "multiple documents") {
		t.Fatalf("a malformed second document is a syntax error: %v", err)
	}
}

func TestP8xYamlSlashEscapeStopsAfterTheClosingQuote(t *testing.T) {
	in := "a: \"x\" \\/"
	if got := ydSlashEscapes(in); got != in {
		t.Fatalf("plain text after a scalar is left alone: %q", got)
	}
}

func TestP8xYamlQuotedAndBlockScalarsStayStrings(t *testing.T) {
	root, err := yamlParseDocument("a: \"5\"\nb: '6'\nc: |\n  7\nd: >\n  8\ne: 9\n", true)
	if err != nil {
		t.Fatal(err)
	}
	v, err := yamlToValue(root)
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["a"] != "5" || m["b"] != "6" || m["c"] != "7\n" || m["d"] != "8\n" || jsValueString(m["e"]) != "9" {
		t.Fatalf("%#v", m)
	}
}

func TestP8xYamlMapValueDepthCountsOneLevelEach(t *testing.T) {
	deep := strings.Repeat("{a: ", 5001) + "x" + strings.Repeat("}", 5001)
	if _, err := yamlParseDocument(deep, false); err != nil {
		t.Fatalf("5001 nested values are within the depth limit: %v", err)
	}
}

func TestP8xYamlKeyErrorsAreReported(t *testing.T) {
	for _, strict := range []bool{true, false} {
		_, err := yamlParseDocument("? !custom a\n: 1\n", strict)
		if err == nil || !strings.Contains(err.Error(), "unsupported tag") {
			t.Fatalf("strict=%t: %v", strict, err)
		}
	}
}

func TestP8xYamlJSONSurrogateEdges(t *testing.T) {
	for in, want := range map[string]string{
		"\"\\uD83D\\uE000\"": "\xed\xa0\xbd" + "\ue000",
		"\"\\uDFFF\"":        "\xed\xbf\xbf",
	} {
		n, err := yamlParseJSON(in)
		if err != nil || n.value != want {
			t.Errorf("%q: got %q %v want %q", in, n.value, err, want)
		}
	}
}

func TestP8xYamlJSONFractionAndObjectSyntax(t *testing.T) {
	n, err := yamlParseJSON("1.5")
	if err != nil || fmt.Sprint(n.value) != "1.5" {
		t.Fatalf("a fraction is part of the number: %v %v", n, err)
	}
	if _, err := yamlParseJSON("{\"\\q\":1}"); err == nil || !strings.Contains(err.Error(), "Bad escaped character") {
		t.Fatalf("a bad key escape is reported as such: %v", err)
	}
	n, err = yamlParseJSON("{\"a\" : 1}")
	if err != nil || len(n.items) != 2 {
		t.Fatalf("whitespace before the colon: %v %v", n, err)
	}
	if _, err := yamlParseJSON("{\"a\":1"); err == nil || !strings.Contains(err.Error(), "Expected ',' or '}'") {
		t.Fatalf("an object cut after a value: %v", err)
	}
}

func TestP8xYamlPositionsUseTheNamedMember(t *testing.T) {
	root, err := yamlParseDocument("actions:\n  - verb: a\nother: x\n", true)
	if err != nil {
		t.Fatal(err)
	}
	pos := yamlPositionsOf(root)
	if len(pos) != 1 || pos[0].line != 2 {
		t.Fatalf("the entry is the first action, not the root: %+v", pos)
	}
}

func TestP8xYamlParamPositionsSkipComplexKeys(t *testing.T) {
	root, err := yamlParseDocument("actions:\n  - params:\n      ? [a]\n      : 1\n      b: 2\n", false)
	if err != nil {
		t.Fatal(err)
	}
	pos := yamlPositionsOf(root)
	if len(pos) != 1 || len(pos[0].params) != 1 {
		t.Fatalf("%+v", pos)
	}
	if _, has := pos[0].params["b"]; !has {
		t.Fatalf("%+v", pos[0].params)
	}
}
