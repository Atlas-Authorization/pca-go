package pca

import (
	"fmt"
	"math"
	"reflect"
	"testing"
)

func TestRsToFixedMatchesJS(t *testing.T) {
	negZero := math.Copysign(0, -1)
	for _, c := range []struct {
		x      float64
		digits int
		want   string
	}{
		{math.NaN(), 2, "NaN"}, {math.Inf(1), 2, "Infinity"}, {math.Inf(-1), 2, "-Infinity"},
		{1e21, 2, "1e+21"}, {-1e21, 2, "-1e+21"}, {1e20, 2, "100000000000000000000.00"},
		{0.5, 0, "1"}, {2.5, 0, "3"}, {-1.5, 0, "-2"}, {1.005, 2, "1.00"}, {1.235, 2, "1.24"}, {0, 2, "0.00"}, {negZero, 2, "0.00"},
		{-0.001, 2, "-0.00"}, {0.0004, 3, "0.000"}, {12.5, 0, "13"}, {0.5, 3, "0.500"}, {123.456, 1, "123.5"}, {7, 3, "7.000"}, {0.07, 1, "0.1"},
	} {
		if got := rsToFixed(c.x, c.digits); got != c.want {
			t.Fatalf("rsToFixed(%v,%d) = %s, want %s", c.x, c.digits, got, c.want)
		}
	}
}

func TestRsNumberHelpers(t *testing.T) {
	if got := rsN(math.Copysign(0, -1)); fmt.Sprint(got) != "0" {
		t.Fatalf("a computed -0 must emit as 0, got %v", got)
	}
	if v := rsN(1.5); v != jsNumber(1.5) {
		t.Fatal(v)
	}
	if v := rsN(math.NaN()); !math.IsNaN(v.(float64)) {
		t.Fatal(v)
	}
	if v := rsN(math.Inf(-1)); !math.IsInf(v.(float64), -1) {
		t.Fatal(v)
	}
	if rsNumStr(math.Copysign(0, -1)) != "0" || rsNumStr(0) != "0" || rsNumStr(1.5) != "1.5" || rsNumStr(-2) != "-2" {
		t.Fatal("rsNumStr")
	}
	for in, want := range map[float64]float64{0.5: 1, 1.5: 2, 2.5: 3, -0.5: 0, -1.5: -1, 0.49: 0} {
		if got := rsRound(in); got != want {
			t.Fatalf("rsRound(%v) = %v", in, got)
		}
	}
	if rsClamp01(-1) != 0 || rsClamp01(2) != 1 || rsClamp01(0.25) != 0.25 {
		t.Fatal("rsClamp01")
	}
	for d, want := range map[float64]int{math.NaN(): 0, 0: 0, -0.5: -1, 0.5: 1, -3: -1, 3: 1} {
		if got := rsCmp(d); got != want {
			t.Fatalf("rsCmp(%v) = %d", d, got)
		}
	}
	if !rsHas(map[string]any{"a": nil}, "a") || rsHas(map[string]any{}, "a") || rsMap("x") != nil || rsMap(map[string]any{"a": 1})["a"] != 1 {
		t.Fatal("rsHas/rsMap")
	}
	if rsJoin([]string{"a", "b"}, "-") != "a-b" {
		t.Fatal("rsJoin")
	}
}

func TestRsObjPairsUp(t *testing.T) {
	if got := rsObj("a", 1, "b", 2, "c", 3); !reflect.DeepEqual(got, map[string]any{"a": 1, "b": 2, "c": 3}) {
		t.Fatalf("%v", got)
	}
	if got := rsObj("a", 1, "dangling"); !reflect.DeepEqual(got, map[string]any{"a": 1}) {
		t.Fatalf("%v", got)
	}
	if got := rsObj(); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestRsTruthyAndPredicates(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{{nil, false}, {false, false}, {true, true}, {"", false}, {"0", true}, {jsNumber(0), false}, {jsNumber(1), true}, {math.NaN(), false}, {map[string]any{}, true}, {[]any{}, true}} {
		if rsTruthy(c.v) != c.want {
			t.Fatalf("rsTruthy(%v)", c.v)
		}
	}
	if !rsFinite(jsNumber(1)) || rsFinite(math.NaN()) || rsFinite(math.Inf(1)) || rsFinite("1") || !rsIsNum(math.Inf(1)) || rsIsNum(math.NaN()) || rsIsNum("1") {
		t.Fatal("rsFinite/rsIsNum")
	}
}
