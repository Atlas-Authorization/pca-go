package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestL2dXpTryMessages(t *testing.T) {
	if err := xpTry(func() { panic("boom") }); err == nil || err.Error() != "explain: boom" {
		t.Fatalf("got %v", err)
	}
	if err := xpTry(func() { xpPanic("thrown") }); err == nil || err.Error() != "thrown" {
		t.Fatalf("got %v", err)
	}
}

func TestL2dXpSlice16Clamps(t *testing.T) {
	if got := xpSlice16("abc", 0, 10); got != "abc" {
		t.Fatalf("got %q", got)
	}
	if got := xpSlice16("abc", 5, 10); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := xpSlice16("abc", 1, -1); got != "bc" {
		t.Fatalf("got %q", got)
	}
}

func TestL2dXpIsFinNegativeInfinity(t *testing.T) {
	if xpIsFin(math.Inf(-1)) || xpIsFin(math.Inf(1)) || !xpIsFin(float64(1)) {
		t.Fatal("finite check")
	}
}

func TestL2dXpGetStringIndexBound(t *testing.T) {
	if got := xpGet("ab", "2"); !xpIsUndef(got) {
		t.Fatalf("got %#v", got)
	}
	if got := xpGet("ab", "1"); got != "b" {
		t.Fatalf("got %#v", got)
	}
}

func TestL2dXpJSONUnserializableThrows(t *testing.T) {
	err := xpTry(func() { xpJSON(make(chan int)) })
	if err == nil || !strings.HasPrefix(err.Error(), "JSON.stringify: ") {
		t.Fatalf("got %v", err)
	}
}

func TestL2dXpToNum(t *testing.T) {
	if xpToNum(true) != 1 || xpToNum(false) != 0 || xpToNum(nil) != 0 {
		t.Fatal("bool/nil")
	}
	if xpToNum([]any{}) != 0 {
		t.Fatal("empty array is 0")
	}
	if xpToNum([]any{xpInt(7)}) != 7 {
		t.Fatal("one-element array")
	}
	if !math.IsNaN(xpToNum(map[string]any{})) || !math.IsNaN(xpToNum(xpUndef)) {
		t.Fatal("NaN expected")
	}
}

func TestL2dXpPrim(t *testing.T) {
	if got := xpPrim(map[string]any{}); got != "[object Object]" {
		t.Fatalf("got %#v", got)
	}
	if got := xpPrim([]any{"a", "b"}); got != "a,b" {
		t.Fatalf("got %#v", got)
	}
}

func TestL2dXpU16Less(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{{"a", "b", true}, {"b", "a", false}, {"a", "ab", true}, {"ab", "a", false}, {"a", "a", false}, {"", "a", true},
		{"b", "aa", false}, {"ab", "ac", true}, {"ac", "ab", false}}
	for _, c := range cases {
		if got := xpU16Less(c.a, c.b); got != c.want {
			t.Fatalf("%q<%q = %v", c.a, c.b, got)
		}
	}
}

func TestL2dXpLtLe(t *testing.T) {
	if !xpLt("a", "b") || xpLt("b", "a") {
		t.Fatal("string lt")
	}
	if !xpLe("a", "b") || !xpLe("a", "a") || xpLe("b", "a") {
		t.Fatal("string le")
	}
	if !xpLe([]any{"a"}, "b") {
		t.Fatal("array operands are compared as their text")
	}
	if !xpLt(xpInt(1), xpInt(2)) || xpLt(xpInt(2), xpInt(2)) {
		t.Fatal("number lt")
	}
}

func TestL2dXpAddOnArray(t *testing.T) {
	if got := xpAdd([]any{"a"}, 1); got != "a1" {
		t.Fatalf("got %#v", got)
	}
	if got := xpAdd(xpInt(2), 1); got != float64(3) {
		t.Fatalf("got %#v", got)
	}
}

func TestL2dXpIterNotIterable(t *testing.T) {
	err := xpTry(func() { xpIter(xpInt(1)) })
	if err == nil || err.Error() != "not iterable" {
		t.Fatalf("got %v", err)
	}
}

func TestL2dXpSliceFromPastEnd(t *testing.T) {
	got := xpSliceFrom([]any{"a"}, 5)
	if !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("got %#v", got)
	}
}

func TestL2dXpShortElevenChars(t *testing.T) {
	if got := xpShort("abcdefghijk"); got != "abcdefghijk" {
		t.Fatalf("got %q", got)
	}
	if got := xpShort("abcdefghijkl"); got != "abcdefghij…" {
		t.Fatalf("got %q", got)
	}
}

func TestL2dXpValueSummaryCapsAtSix(t *testing.T) {
	keys := []string{"a", "b", "c", "d", "e", "f", "g"}
	m := map[string]any{}
	for i, k := range keys {
		m[k] = xpInt(i)
	}
	if got := xpValueSummary(xpRest{keys: keys, m: m}); got != "a=0, b=1, c=2, d=3, e=4, f=5" {
		t.Fatalf("got %q", got)
	}
	if got := xpValueSummary(xpRest{keys: keys[:6], m: m}); got != "a=0, b=1, c=2, d=3, e=4, f=5" {
		t.Fatalf("six keys: %q", got)
	}
}

func TestL2dXpCondToTextDepthAndMalformed(t *testing.T) {
	c := map[string]any{"field": "a", "op": "eq", "value": xpInt(1)}
	if got := xpCondToText(c, 7); got != "…" {
		t.Fatalf("depth 7: %q", got)
	}
	if got := xpCondToText(c, 6); got != "a eq 1" {
		t.Fatalf("depth 6: %q", got)
	}
	if got := xpCondToText("x", 0); got != "<malformed>" {
		t.Fatalf("got %q", got)
	}
}

func TestL2dXpWhereSummaryEmpty(t *testing.T) {
	if got := xpWhereSummary(nil); got != "any (no where-bound)" {
		t.Fatalf("got %q", got)
	}
	if got := xpWhereSummary([]any{}); got != "any (no where-bound)" {
		t.Fatalf("got %q", got)
	}
}
