package pca

import "testing"

func TestP8xAp2Alpha3ChecksTheFirstLetter(t *testing.T) {
	for _, s := range []string{"1BC", "aBC", "[BC", "@BC"} {
		if ap2Alpha3(s) {
			t.Fatalf("%q accepted", s)
		}
	}
}

func TestP8xAp2StrOfUndefined(t *testing.T) {
	if got := ap2Str(ap2U); got != "undefined" {
		t.Fatalf("got %q", got)
	}
	if got := ap2Str(nil); got != "null" {
		t.Fatalf("got %q", got)
	}
}

// An undefined member is left out of the serialization, like JSON.stringify.
func TestP8xAp2StringifyDropsUndefinedMembers(t *testing.T) {
	s, err := ap2Stringify(map[string]any{"a": ap2U, "b": 1.0})
	if err != nil || s != `{"b":1}` {
		t.Fatalf("got %q %v", s, err)
	}
	if got := ap2JSON(ap2U); got != "undefined" {
		t.Fatalf("got %q", got)
	}
}

// A refused parse reports no duplicate, even when a repeated key was seen before the failure.
func TestP8xAp2ParseErrorReportsNoDuplicate(t *testing.T) {
	for _, text := range []string{`{`, `{"a":1,"a":2,`, `{"a":1,"a":2,x`} {
		v, dup, has, err := ap2ParseText(text)
		if err == nil || v != nil || dup != "" || has {
			t.Fatalf("%q: %v %q %v %v", text, v, dup, has, err)
		}
	}
}

// Input that ends inside an object key, a string or an escape is an unexpected end, never an out-of-range read.
func TestP8xAp2ParseTruncatedInputIsAnUnexpectedEnd(t *testing.T) {
	for _, text := range []string{`{"a"`, `"abc`, `"abc\`, `{"a`, `{"a":"b`} {
		if got := l5gParseErr(t, text); got != "Unexpected end of JSON input" {
			t.Fatalf("%q: %s", text, got)
		}
	}
}
