package pca

import (
	"strings"
	"testing"
)

func TestM5xXpCondToTextNotDepthAndRef(t *testing.T) {
	var node any = map[string]any{"field": "a", "op": "eq"}
	for i := 0; i < 8; i++ {
		node = map[string]any{"not": node}
	}
	if got := xpCondToText(node, 0); got != strings.Repeat("NOT ", 7)+"…" {
		t.Errorf("not chain: %q", got)
	}
	if got := xpCondToText(map[string]any{"field": "a", "op": "eq", "ref": "b"}, 0); got != "a eq →b" {
		t.Errorf("ref operand: %q", got)
	}
}

// Mixed operands compare as numbers: a string only compares as text against another string.
func TestM5xXpLeMixedOperandsAreNumeric(t *testing.T) {
	if xpLe(10.0, "9") {
		t.Fatal("10 <= 9 is false")
	}
	if !xpLe("9", 10.0) {
		t.Fatal("9 <= 10 is true")
	}
}
