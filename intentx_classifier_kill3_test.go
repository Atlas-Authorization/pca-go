package pca

import "testing"

func TestP1xSortedLabelsRefusesANonStringLabel(t *testing.T) {
	_, err := ixTry(func() any { return ixSortedLabels([]any{"a", 1.0}) })
	if err == nil {
		t.Fatalf("got %v", err)
	}
}
