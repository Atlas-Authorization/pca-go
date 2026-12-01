package pca

import (
	"math"
	"testing"
)

func TestP5xDlpStrictnessMalformedSortsFirst(t *testing.T) {
	if got := dlpStrictness(map[string]any{"maxTaintForAuto": "bad"}); !math.IsInf(got, -1) {
		t.Fatalf("malformed ceiling: %v", got)
	}
	if got := dlpStrictness(map[string]any{"maxTaintForAuto": 2.0}); got != 2 {
		t.Fatalf("numeric ceiling: %v", got)
	}
	if got := dlpStrictness(map[string]any{}); !math.IsInf(got, 1) {
		t.Fatalf("absent ceiling: %v", got)
	}
	// same resource: the malformed class wins over a lenient sibling listed before it
	classes := []any{
		map[string]any{"name": "good", "resource": "r", "maxTaintForAuto": 1.0},
		map[string]any{"name": "bad", "resource": "r", "maxTaintForAuto": "bad"},
	}
	c, err := dlpClassFor(classes, map[string]any{"resource": "r", "verb": "v"})
	if err != nil || c["name"] != "bad" {
		t.Fatalf("got %v %v", c, err)
	}
}
