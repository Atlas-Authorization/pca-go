package pca

import (
	"math"
	"strings"
	"testing"
)

func TestP2xA2aJCSNestingBoundary(t *testing.T) {
	for _, arr := range []bool{true, false} {
		var sb strings.Builder
		if err := a2acJCS(&sb, n4uNest(64, arr), 1); err != nil {
			t.Errorf("64 deep (arr=%v): %v", arr, err)
		}
		sb.Reset()
		if err := a2acJCS(&sb, n4uNest(65, arr), 1); err == nil || err.Error() != "jcs: nesting too deep" {
			t.Errorf("65 deep (arr=%v): %v", arr, err)
		}
	}
}

func TestP2xA2aJCSRefusesNonFiniteNumbers(t *testing.T) {
	for name, f := range map[string]float64{"NaN": math.NaN(), "+Inf": math.Inf(1), "-Inf": math.Inf(-1)} {
		var sb strings.Builder
		if err := a2acJCS(&sb, f, 1); err == nil || err.Error() != "jcs: non-finite number" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestP2xA2aAssertSegmentsTooLong(t *testing.T) {
	if err := a2acAssertSegments(strings.Repeat("A", DefaultMaxJWSBytes), "AAAA"); err == nil || err.Error() != "non-canonical compact JWS: too-long" {
		t.Fatalf("%v", err)
	}
}
