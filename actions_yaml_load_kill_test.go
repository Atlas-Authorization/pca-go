package pca

import (
	"errors"
	"strings"
	"testing"
)

func ydKillLoadErr(t *testing.T, err error) *YamlLoadError {
	t.Helper()
	var le *YamlLoadError
	if !errors.As(err, &le) {
		t.Fatalf("want a YamlLoadError, got %v", err)
	}
	return le
}

func TestYamlKeyStringKinds(t *testing.T) {
	for _, tc := range []struct {
		in   any
		want string
	}{
		{nil, "null"}, {true, "true"}, {false, "false"}, {"s", "s"}, {0.0, "0"}, {1.5, "1.5"},
	} {
		if got := yamlKeyString(tc.in); got != tc.want {
			t.Errorf("%v: got %q want %q", tc.in, got, tc.want)
		}
	}
}

func TestYdSourceCharBounds(t *testing.T) {
	lines := [][]rune{[]rune("ab"), []rune("cd")}
	for _, tc := range []struct {
		line, col int
		want      rune
	}{
		{1, 1, 'a'}, {1, 2, 'b'}, {2, 1, 'c'}, {2, 2, 'd'},
		{0, 1, -1}, {1, 0, -1}, {3, 1, -1}, {1, 3, -1}, {2, 3, -1},
	} {
		if got := ydSourceChar(lines, tc.line, tc.col); got != tc.want {
			t.Errorf("(%d,%d): got %d want %d", tc.line, tc.col, got, tc.want)
		}
	}
}

func TestYamlMultipleDocumentsPosition(t *testing.T) {
	_, err := yamlParseDocument("a: 1\n---\nb: 2\n", true)
	le := ydKillLoadErr(t, err)
	if le.Line != 1 || le.Column != 1 || !strings.Contains(le.Message, "multiple documents") {
		t.Fatalf("got %+v", le)
	}
}

func TestYdSyntaxLine(t *testing.T) {
	le := ydKillLoadErr(t, ydSyntax(errors.New("yaml: boom")))
	if le.Line != 1 || le.Column != 1 || le.Message != "boom" {
		t.Fatalf("no line in the message: %+v", le)
	}
	le = ydKillLoadErr(t, ydSyntax(errors.New("yaml: line 7: bad")))
	if le.Line != 7 || le.Column != 1 || le.Message != "line 7: bad" {
		t.Fatalf("line in the message: %+v", le)
	}
}

func TestYdSlashEscapesStates(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"\"a\\/b\"", "\"a/b\""},
		{"# \"a\\/b\"\nx", "# \"a\\/b\"\nx"},
		{"a: 1 #\"x\\/y\"\n", "a: 1 #\"x\\/y\"\n"},
		{"a#b \"x\\/y\"\n", "a#b \"x/y\"\n"},
		{"a#b\t\"x\\/y\"\n", "a#b\t\"x/y\"\n"},
		{"x # c\n\"a\\/b\"", "x # c\n\"a/b\""},
		{"'a\\/b'", "'a\\/b'"},
		{"'a' \"b\\/c\"", "'a' \"b/c\""},
		{"'a''b' \"c\\/d\"", "'a''b' \"c/d\""},
		{"'it''s \"\\/\"' \"\\/\"", "'it''s \"\\/\"' \"/\""},
		{"[\"\\/\", \"\\\\/\"]", "[\"/\", \"\\\\/\"]"},
	} {
		if got := ydSlashEscapes(tc.in); got != tc.want {
			t.Errorf("%q: got %q want %q", tc.in, got, tc.want)
		}
	}
}

func TestYamlJSONDepthLimit(t *testing.T) {
	deep := strings.Repeat("[", ydMaxDepth+2) + strings.Repeat("]", ydMaxDepth+2)
	if _, err := yamlParseJSON(deep); err == nil || !strings.Contains(err.Error(), "Nesting too deep") {
		t.Fatalf("an array past the depth limit: %v", err)
	}
	deepObj := strings.Repeat("{\"a\":", ydMaxDepth+2) + "1" + strings.Repeat("}", ydMaxDepth+2)
	if _, err := yamlParseJSON(deepObj); err == nil || !strings.Contains(err.Error(), "Nesting too deep") {
		t.Fatalf("an object past the depth limit: %v", err)
	}
	ok := strings.Repeat("[", ydMaxDepth) + strings.Repeat("]", ydMaxDepth)
	if _, err := yamlParseJSON(ok); err != nil {
		t.Fatalf("nesting at the limit is fine: %v", err)
	}
}

func TestYamlJSONErrorsAndPositions(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"\n\n[1,\n", "Unexpected end of JSON input"},
		{"\"abc", "Unterminated string"},
		{"\"abc\\", "Unterminated string"},
		{"{\"a\"", "Expected ':'"},
		{"{\"a\" 1}", "Expected ':'"},
		{"[1", "Expected ',' or ']'"},
		{"[1 2]", "Expected ',' or ']'"},
		{"[x]", "Unexpected token"},
		{"\"\xff\"", "invalid UTF-8"},
		{"\"\\u12\"", "Bad Unicode escape"},
		{"\"\\q\"", "Bad escaped character"},
		{"\"a\x01\"", "Bad control character"},
	} {
		_, err := yamlParseJSON(tc.in)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v want %q", tc.in, err, tc.want)
			continue
		}
		if le := ydKillLoadErr(t, err); le.Line != 1 || le.Column != 1 {
			t.Errorf("%q: JSON errors sit at 1:1, got %d:%d", tc.in, le.Line, le.Column)
		}
	}
	// a bare string must parse and be that string
	n, err := yamlParseJSON("\"abc\"")
	if err != nil || n.value != "abc" {
		t.Fatalf("string: %v %v", n, err)
	}
	// positions across line breaks: CRLF is one break, a lone CR is a break
	for _, in := range []string{"[\r\n1]", "[\r1]", "[\n1]"} {
		n, err := yamlParseJSON(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := n.items[0]; got.line != 2 || got.col != 1 {
			t.Errorf("%q: element at %d:%d", in, got.line, got.col)
		}
	}
	if _, err := yamlParseJSON("1\r"); err != nil {
		t.Fatalf("trailing CR is whitespace: %v", err)
	}
	if n, err := yamlParseJSON("[ ]"); err != nil || n.kind != "seq" || len(n.items) != 0 {
		t.Fatalf("[ ]: %v %v", n, err)
	}
	if n, err := yamlParseJSON("1e5"); err != nil || n.value == nil {
		t.Fatalf("1e5: %v %v", n, err)
	}
	if n, err := yamlParseJSON("[1e+5, 1E-2]"); err != nil || len(n.items) != 2 {
		t.Fatalf("signed exponents: %v %v", n, err)
	}
}

func TestYamlJSONSurrogateEscapes(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"\"\\uDC00\\uDC00\"", "\xed\xb0\x80\xed\xb0\x80"},
		{"\"\\uD83D\\u0041\"", "\xed\xa0\xbd" + "A"},
		{"\"\\uD83D\\uDE00\"", "\U0001F600"},
		{"\"\\uD800\"", "\xed\xa0\x80"},
		{"\"\\uE000\"", "\ue000"},
	} {
		n, err := yamlParseJSON(tc.in)
		if err != nil || n.value != tc.want {
			t.Errorf("%q: got %q %v want %q", tc.in, n.value, err, tc.want)
		}
	}
}

func TestYamlToValueNestedComplexKey(t *testing.T) {
	bad := &ydNode{kind: "map", items: []*ydNode{{kind: "seq"}, {kind: "scalar", value: "x"}}}
	if _, err := yamlToValue(&ydNode{kind: "seq", items: []*ydNode{bad}}); err == nil {
		t.Fatal("a complex key inside a sequence must be refused")
	}
}

func TestYamlAttachPositionsMoreDefsThanPositions(t *testing.T) {
	res := map[string]any{
		"errors": []any{},
		"locs":   map[string]any{},
		"defs":   []any{map[string]any{"verb": "a"}, map[string]any{"verb": "b"}},
	}
	yamlAttachPositions(res, []yamlPos{{line: 3, col: 4, params: map[string][2]int{}}})
	locs := res["locs"].(map[string]any)
	if _, has := locs["a"]; !has {
		t.Fatalf("first def should be located: %v", locs)
	}
	if _, has := locs["b"]; has {
		t.Fatalf("second def has no position: %v", locs)
	}
}

// a complex key holding 5000 block and flow sequences: the scalar sits at depth 1 + levels
func ydKeyNest(flow int) string {
	return "? " + strings.Repeat("- ", 5000) + strings.Repeat("[", flow) + "x" + strings.Repeat("]", flow) + "\n: v\n"
}

func TestYamlConvertDepthLimit(t *testing.T) {
	if _, err := yamlParseDocument(ydKeyNest(5000), false); err == nil || !strings.Contains(err.Error(), "exceeded max depth") {
		t.Fatalf("a scalar at depth %d must be refused: %v", ydMaxDepth+1, err)
	}
	if _, err := yamlParseDocument(ydKeyNest(4999), false); err != nil {
		t.Fatalf("a scalar at the depth limit is accepted: %v", err)
	}
}
