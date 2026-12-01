package pca

import "testing"

// provenance_discharge.go LowerMedian: the empty list errors with a zero value.
func TestN1xLowerMedianEmptyIsZero(t *testing.T) {
	m, err := LowerMedian(nil)
	if err == nil || m != 0 {
		t.Fatalf("%v %v", m, err)
	}
}
