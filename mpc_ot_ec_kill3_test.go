package pca

import (
	"strings"
	"testing"
)

func TestM2xAssertInSubgroupRefusesNilPoint(t *testing.T) {
	err := MpcEcAssertInSubgroup(nil, "lbl")
	if err == nil || !strings.Contains(err.Error(), "lbl: not on curve") {
		t.Fatalf("got %v", err)
	}
}
