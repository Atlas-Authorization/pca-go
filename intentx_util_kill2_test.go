package pca

import (
	"encoding/json"
	"math"
	"testing"
)

func TestN7xIxIsFinRefusesBothInfinities(t *testing.T) {
	for _, f := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		if ixIsFin(f) {
			t.Errorf("%v is not finite", f)
		}
	}
	if !ixIsFin(1.5) || ixIsFin("1") {
		t.Fatal("a finite number is finite, a string is not")
	}
}

// Strings that differ but share their UTF-16 units (two invalid bytes) keep their input order: the sort is stable.
func TestN7xIxSortU16IsStableOnEqualUnits(t *testing.T) {
	got := ixSortU16([]string{"\xff", "\xfe"})
	if got[0] != "\xff" || got[1] != "\xfe" {
		t.Fatalf("%q", got)
	}
}

func TestN7xIxNumsConvertsNestedNumbers(t *testing.T) {
	m := ixNums(map[string]any{"a": 1.5, "b": []any{2.0, map[string]any{"c": 3.0}}}).(map[string]any)
	if n, ok := m["a"].(json.Number); !ok || n != "1.5" {
		t.Fatalf("map member: %v", m["a"])
	}
	l := m["b"].([]any)
	if n, ok := l[0].(json.Number); !ok || n != "2" {
		t.Fatalf("list member: %v", l[0])
	}
	if n, ok := l[1].(map[string]any)["c"].(json.Number); !ok || n != "3" {
		t.Fatalf("nested member: %v", l[1])
	}
}
