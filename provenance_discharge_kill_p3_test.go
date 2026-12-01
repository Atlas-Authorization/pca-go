package pca

import "testing"

func TestP3xLowerMedianOddFive(t *testing.T) {
	if m, err := LowerMedian([]float64{5, 1, 4, 2, 3}); err != nil || m != 3 {
		t.Fatalf("median %v %v", m, err)
	}
	if m, _ := LowerMedian([]float64{1, 2, 3, 4, 5, 6, 7}); m != 4 {
		t.Fatalf("median of 7: %v", m)
	}
}
