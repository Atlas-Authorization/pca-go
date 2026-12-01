package pca

import (
	"strings"
	"testing"
)

func TestP5xWhereSummaryStartsAtDepthZero(t *testing.T) {
	var node any = map[string]any{"field": "a", "op": "eq", "value": xpInt(1)}
	for i := 0; i < 8; i++ {
		node = map[string]any{"not": node}
	}
	if got := xpWhereSummary([]any{node}); got != strings.Repeat("NOT ", 7)+"…" {
		t.Fatalf("got %q", got)
	}
}

func TestP5xSlice16ZeroWidthEnd(t *testing.T) {
	if got := xpSlice16("abc", 0, 0); got != "" {
		t.Fatalf("an end of 0 is an empty slice: %q", got)
	}
	if got := xpSlice16("abc", 1, 2); got != "b" {
		t.Fatalf("got %q", got)
	}
}
