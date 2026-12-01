package pca

import (
	"reflect"
	"testing"
)

func TestN5xAnlSpreadOfAnArraySpreadsItsIndices(t *testing.T) {
	got := anlSpread([]any{"a", 2.0})
	if !reflect.DeepEqual(got, map[string]any{"0": "a", "1": 2.0}) {
		t.Fatalf("got %v", got)
	}
}

func TestN5xAnlIsGroupAndLeaf(t *testing.T) {
	for _, v := range []any{nil, "x", 5.0, []any{}} {
		if anlIsGroup(v) {
			t.Fatalf("%v is not a group", v)
		}
	}
	for _, k := range []string{"all_of", "any_of", "not"} {
		g := map[string]any{k: []any{}, "field": "f"}
		if !anlIsGroup(g) {
			t.Fatalf("%s makes a group", k)
		}
		if m, ok := anlLeaf(g); ok || m != nil {
			t.Fatalf("a group with a field is not a leaf: %v", k)
		}
	}
	if m, ok := anlLeaf(map[string]any{"field": "f"}); !ok || m == nil {
		t.Fatal("a plain field condition is a leaf")
	}
}

func TestN5xAnlSortedFSortsInPlace(t *testing.T) {
	xs := []float64{3, 1, 2}
	anlSortedF(xs)
	if !reflect.DeepEqual(xs, []float64{1, 2, 3}) {
		t.Fatalf("got %v", xs)
	}
}
