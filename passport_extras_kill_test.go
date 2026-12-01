package pca

import (
	"math"
	"testing"
)

func TestL6MatchesBindingOkReturnsNonNilEmptyReasons(t *testing.T) {
	ok, reasons := MatchesBinding(map[string]any{}, map[string]any{})
	if !ok || reasons == nil || len(reasons) != 0 {
		t.Fatalf("ok=%v reasons=%#v", ok, reasons)
	}
}

func TestL6AnySafeIntBounds(t *testing.T) {
	type c struct {
		in   any
		want bool
	}
	for i, x := range []c{
		{int64(maxSafeInt), true}, {int64(-maxSafeInt), true},
		{int64(maxSafeInt) + 1, false}, {-int64(maxSafeInt) - 1, false},
		{float64(maxSafeInt), true}, {-float64(maxSafeInt), true},
		{float64(maxSafeInt) + 2, false}, {-float64(maxSafeInt) - 2, false},
		{1.5, false}, {0.0, true}, {math.Copysign(0, -1), false}, {-3.0, true},
	} {
		if _, ok := anySafeInt(x.in); ok != x.want {
			t.Fatalf("case %d (%v): ok=%v want %v", i, x.in, ok, x.want)
		}
	}
}
