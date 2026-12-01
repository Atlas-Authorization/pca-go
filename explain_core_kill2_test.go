package pca

import (
	"strings"
	"testing"
)

func TestN3yXpLengthAndIndexBounds(t *testing.T) {
	if got := xpGet([]any{"a", "b"}, "length"); got != jsonNumberOf(int64(2)) {
		t.Fatalf("array length: %#v", got)
	}
	if got := xpGet("abc", "length"); got != jsonNumberOf(int64(3)) {
		t.Fatalf("string length: %#v", got)
	}
	if n, ok := xpIsIdx("999999999"); !ok || n != 999999999 {
		t.Fatalf("nine digits: %d %v", n, ok)
	}
	if _, ok := xpIsIdx("1234567890"); ok {
		t.Fatal("ten digits is not an index")
	}
}

func TestN3yXpSliceFrom(t *testing.T) {
	for n, want := range map[int]string{0: "abc", 1: "bc", 2: "c", 3: ""} {
		if got := xpSliceFrom("abc", n); got != want {
			t.Errorf("from %d: %#v", n, got)
		}
	}
	err := xpTry(func() { xpSliceFrom(xpInt(1), 1) })
	if err == nil || err.Error() != "slice is not a function" {
		t.Fatalf("got %v", err)
	}
}

func TestN3yXpCondToTextNestingDepth(t *testing.T) {
	for _, c := range []struct{ key, join string }{{"all_of", " AND "}, {"any_of", " OR "}} {
		var node any = map[string]any{"field": "a", "op": "eq"}
		for i := 0; i < 8; i++ {
			node = map[string]any{c.key: []any{node}}
		}
		if got := xpCondToText(node, 0); got != strings.Repeat("(", 7)+"…"+strings.Repeat(")", 7) {
			t.Errorf("%s: %q", c.key, got)
		}
	}
	two := map[string]any{"all_of": []any{map[string]any{"field": "a", "op": "eq"}, map[string]any{"field": "b", "op": "eq"}}}
	if got := xpCondToText(two, 0); got != "(a eq AND b eq)" {
		t.Errorf("a leaf without a value has no operand: %q", got)
	}
}
