package pca

import "testing"

// More mutation kills for ap2_json.go (the surrogate pair path is written with explicit escapes).

func TestN8xAp2StrictEqUndefined(t *testing.T) {
	if !ap2StrictEq(ap2U, ap2U) {
		t.Fatal("undefined === undefined")
	}
	if ap2StrictEq(ap2U, nil) || ap2StrictEq(nil, ap2U) || ap2StrictEq(ap2U, "x") {
		t.Fatal("undefined is only equal to undefined")
	}
}

func TestN8xAp2MapIgnoresDanglingKey(t *testing.T) {
	m := ap2Map("a", 1.0, "dangling")
	if len(m) != 1 || m["a"] != 1.0 {
		t.Fatalf("a trailing key without a value is dropped: %v", m)
	}
}

func TestN8xAp2StringifyUnserializable(t *testing.T) {
	bad := func() {}
	if got := ap2StringifySorted(bad); got != "\x00unserializable" {
		t.Fatalf("%q", got)
	}
	if got := ap2StringifySorted(map[string]any{"a": bad}); got != "\x00unserializable" {
		t.Fatalf("a nested failure must surface: %q", got)
	}
	if _, err := ap2Stringify(map[string]any{"a": bad}); err == nil {
		t.Fatal("a nested failure must surface")
	}
	if got := ap2JSON(bad); got != "null" {
		t.Fatalf("%q", got)
	}
}

func TestN8xAp2ParseTrailingGarbageHasNoDup(t *testing.T) {
	_, dup, has, err := ap2ParseText("1 x")
	if err == nil || has || dup != "" {
		t.Fatalf("%q %v %v", dup, has, err)
	}
}

func TestN8xAp2ParseWhitespace(t *testing.T) {
	for _, text := range []string{`{ "a" : 1 , "b" : 2 }`, `{"a":1, "b":2}`, "{\t\"a\"\n:\r1,\t\"b\":2}"} {
		v, _, _, err := ap2ParseText(text)
		m, ok := v.(map[string]any)
		if err != nil || !ok || len(m) != 2 {
			t.Fatalf("%q: %v %v", text, v, err)
		}
	}
	if v, _, _, err := ap2ParseText(`[ 1 , 2 ]`); err != nil || len(v.([]any)) != 2 {
		t.Fatalf("array whitespace: %v %v", v, err)
	}
	if v, _, _, err := ap2ParseText(`{ }`); err != nil || len(v.(map[string]any)) != 0 {
		t.Fatalf("empty object with space: %v %v", v, err)
	}
	if v, _, _, err := ap2ParseText(`[ ]`); err != nil || len(v.([]any)) != 0 {
		t.Fatalf("empty array with space: %v %v", v, err)
	}
}

func TestN8xAp2ParseArraySeparator(t *testing.T) {
	if got := l5gParseErr(t, `[1 2]`); got != "Unexpected token in JSON at position 3" {
		t.Fatalf("%s", got)
	}
	if got := l5gParseErr(t, `[1`); got != "Unexpected end of JSON input" {
		t.Fatalf("%s", got)
	}
}

func TestN8xAp2ParseSurrogates(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"\"\\uD83D\\uDE00\"", "\U0001F600"},
		{"\"\\uD83D\\uDE00x\"", "\U0001F600x"},
		{"\"\\uD800\\uDC00\"", "\U00010000"},
		{"\"\\uDBFF\\uDFFF\"", "\U0010FFFF"},
		{"\"\\uD83D\\u0041\"", "\xed\xa0\xbdA"},
		{"\"\\uD83D\\uE000\"", "\xed\xa0\xbd\xee\x80\x80"},
		{"\"\\uD83DxxDC00\"", "\xed\xa0\xbdxxDC00"},
		{"\"\\uD83D\"", "\xed\xa0\xbd"},
		{"\"\\uD83D\\uDBFF\"", "\xed\xa0\xbd\xed\xaf\xbf"},
		{"\"\\uDFFF\"", "\xed\xbf\xbf"},
	} {
		if got := l5gParseStr(t, c.text); got != c.want {
			t.Fatalf("%s = %q, want %q", c.text, got, c.want)
		}
	}
}

func TestN8xAp2DecodeSegmentErrors(t *testing.T) {
	if _, err := ap2DecodeJSONSegment("a*b", "w"); err == nil || err.Error() != "w: not base64url" {
		t.Fatalf("%v", err)
	}
	if _, err := ap2DecodeJSONSegment(ap2B64uEnc([]byte("{")), "w"); err == nil || err.Error() != "w: invalid JSON (Unexpected end of JSON input)" {
		t.Fatalf("%v", err)
	}
	if _, err := ap2DecodeJSONSegment(ap2B64uEnc([]byte("[1]")), "w"); err == nil || err.Error() != "w: must be a JSON object" {
		t.Fatalf("%v", err)
	}
	if _, err := ap2DecodeJSONSegment(ap2B64uEnc([]byte(`{"a":1,"a":2}`)), "w"); err == nil || err.Error() != `w: duplicate key "a"` {
		t.Fatalf("%v", err)
	}
	m, err := ap2DecodeJSONSegment(ap2B64uEnc([]byte(`{"a":1}`)), "w")
	if err != nil || len(m) != 1 {
		t.Fatalf("%v %v", m, err)
	}
}
