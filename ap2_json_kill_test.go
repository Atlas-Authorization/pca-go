package pca

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// Mutation kills for ap2_json.go.

func l5gParseErr(t *testing.T, text string) string {
	t.Helper()
	_, _, _, err := ap2ParseText(text)
	if err == nil {
		t.Fatalf("%q must not parse", text)
	}
	return err.Error()
}

func l5gParseStr(t *testing.T, text string) string {
	t.Helper()
	v, _, _, err := ap2ParseText(text)
	s, ok := v.(string)
	if err != nil || !ok {
		t.Fatalf("%q: %v %v", text, v, err)
	}
	return s
}

func TestL5gAp2Small(t *testing.T) {
	if ap2Alpha3("AB1") || ap2Alpha3("A1B") || !ap2Alpha3("ABC") || ap2Alpha3("ABCD") {
		t.Fatal("alpha3")
	}
	if ap2Alpha3("AB[") || !ap2Alpha3("AZZ") {
		t.Fatal("alpha3 range ends")
	}
	if ap2Alpha3("ABa") {
		t.Fatal("the last letter is checked")
	}
	m := ap2New().set("a", ap2U).set("b", 1.0).done()
	if _, has := m["a"]; has || len(m) != 1 {
		t.Fatalf("an undefined member is not stored: %v", m)
	}
	if ap2Get("x", "k") != ap2U || ap2Get(map[string]any{"k": 1.0}, "k") != 1.0 {
		t.Fatal("ap2Get")
	}
}

func TestL5gAp2StringifyNumbers(t *testing.T) {
	for _, f := range []string{"1.7976931348623157e308", "-1.7976931348623157e308"} {
		s, err := ap2Stringify(json.Number(f))
		if err != nil || s == "null" {
			t.Fatalf("the largest double is a number: %q %v", s, err)
		}
	}
	if s, _ := ap2Stringify(math.Inf(1)); s != "null" {
		t.Fatalf("infinity: %q", s)
	}
	if s, _ := ap2Stringify(math.Inf(-1)); s != "null" {
		t.Fatalf("-infinity: %q", s)
	}
	if got := ap2StringifySorted(map[string]any{"b": json.Number("1"), "a": json.Number("2"), "c": json.Number("3")}); got != `{"a":2,"b":1,"c":3}` {
		t.Fatalf("sorted: %s", got)
	}
}

func TestL5gAp2ParseNesting(t *testing.T) {
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	if _, _, _, err := ap2ParseText(deep(65537)); err != nil {
		t.Fatalf("the deepest accepted nesting: %v", err)
	}
	if msg := l5gParseErr(t, deep(65538)); msg != "JSON nesting too deep" {
		t.Fatalf("one deeper: %s", msg)
	}
}

func TestL5gAp2ParseStructureErrors(t *testing.T) {
	for text, want := range map[string]string{
		`{a:1}`:    "Unexpected token in JSON at position 1",
		`{"a":}`:   "Unexpected token in JSON at position 5",
		`{"a":1 x}`: "Unexpected token in JSON at position 7",
		`{"a":1`:   "Unexpected end of JSON input",
		`[}`:       "Unexpected token in JSON at position 1",
		`[true,1]x`: "Unexpected token in JSON at position 8",
		`[-x]`:     "Unexpected token in JSON at position 2",
		`[1e,1]`:   "Unexpected token in JSON at position 3",
		`[-,1]`:    "Unexpected token in JSON at position 2",
		`[[,2]`:    "Unexpected token in JSON at position 2",
		`[{"a":,1]`: "Unexpected token in JSON at position 6",
		`1e`:       "Unexpected token in JSON at position 2",
		`1.`:       "Unexpected token in JSON at position 2",
		`-`:        "Unexpected token in JSON at position 1",
	} {
		if got := l5gParseErr(t, text); got != want {
			t.Fatalf("%q: %q, want %q", text, got, want)
		}
	}
	if v, _, _, err := ap2ParseText(`[true,1]`); err != nil || len(v.([]any)) != 2 {
		t.Fatalf("a true literal advances four bytes: %v %v", v, err)
	}
	for _, text := range []string{"1.5", "1e5", "-0", "12"} {
		if v, _, _, err := ap2ParseText(text); err != nil || v != json.Number(text) {
			t.Fatalf("number %q: %v %v", text, v, err)
		}
	}
}

func TestL5gAp2ParseFirstDuplicate(t *testing.T) {
	_, dup, has, err := ap2ParseText(`{"a":1,"a":2,"b":1,"b":2}`)
	if err != nil || !has || dup != "a" {
		t.Fatalf("the first repeated key is reported: %q %v %v", dup, has, err)
	}
}

func TestL5gAp2ParseStringEscapes(t *testing.T) {
	if got := l5gParseStr(t, `"\b\f\n\r\t\"\\\/"`); got != "\b\f\n\r\t\"\\/" {
		t.Fatalf("escapes %q", got)
	}
	for _, c := range []struct{ text, want string }{
		{`"\f"`, "\f"}, {`"\n"`, "\n"}, {`"\r"`, "\r"}, {`"\t"`, "\t"},
		{`"😀"`, "\U0001F600"},
		{`"😀x"`, "\U0001F600x"},
		{`"𐀀"`, "\U00010000"},
		{`"􏿿"`, "\U0010FFFF"},
		{`"\uDC00"`, "\xed\xb0\x80"},
		{`"\uDC00\uDC00"`, "\xed\xb0\x80\xed\xb0\x80"},
		{`"\uD800"`, "\xed\xa0\x80"},
		{`"\uD800A"`, "\xed\xa0\x80A"},
		{`"\uD800x"`, "\xed\xa0\x80x"},
		{`"é"`, "é"},
	} {
		if got := l5gParseStr(t, c.text); got != c.want {
			t.Fatalf("%s = %q, want %q", c.text, got, c.want)
		}
	}
	for _, text := range []string{`"\uZZZZ"`, `"\q"`} {
		p := &ap2JP{s: text}
		if s, err := p.str(); s != "" || err == nil {
			t.Fatalf("%s: %q %v", text, s, err)
		}
	}
	if got := l5gParseErr(t, `"\q"`); got != "Unexpected token in JSON at position 2" {
		t.Fatalf("bad escape: %s", got)
	}
}

func TestL5gAp2WellFormedAndSegments(t *testing.T) {
	for in, want := range map[string]string{
		"\xED\xA0\x80":             "�",
		"\xED\xBF\xBF":             "�",
		"\xED\x9F\xBF":             "\xED\x9F\xBF",
		"\xED\xA0\x80\xED\xA0":     "�\xED\xA0",
		"a\xED\xA0\x80b":           "a�b",
	} {
		if got := ap2WellFormed(in); got != want {
			t.Fatalf("%q -> %q, want %q", in, got, want)
		}
	}
	if s, err := ap2Utf8Text([]byte{0xff, 0xfe}, "w"); s != "" || err == nil || err.Error() != "w: not valid UTF-8" {
		t.Fatalf("invalid utf-8: %q %v", s, err)
	}
	seg := ap2B64uEnc([]byte{0xff, 0xfe})
	if _, err := ap2DecodeJSONSegment(seg, "w"); err == nil || err.Error() != "w: not valid UTF-8" {
		t.Fatalf("segment: %v", err)
	}
}
