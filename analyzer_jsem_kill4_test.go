package pca

import (
	"math"
	"reflect"
	"testing"
)

func TestP3xAnlFinRefusesEveryNonFiniteNumber(t *testing.T) {
	for _, v := range []any{math.Inf(1), math.Inf(-1), math.NaN()} {
		if f, ok := anlFin(v); ok || f != 0 {
			t.Fatalf("anlFin(%v) = %v %v", v, f, ok)
		}
	}
	if f, ok := anlFin(2.5); !ok || f != 2.5 {
		t.Fatalf("a finite number: %v %v", f, ok)
	}
	if anlIsFin(math.Inf(-1)) || !anlIsFin(0.0) {
		t.Fatal("anlIsFin")
	}
}

func TestP3xAnlStrictEqUndefinedOnlyEqualsUndefined(t *testing.T) {
	if !anlStrictEq(anlUndef, anlUndef) {
		t.Fatal("undefined === undefined")
	}
	for _, o := range []any{nil, 0.0, "", false, []any{}} {
		if anlStrictEq(anlUndef, o) || anlStrictEq(o, anlUndef) {
			t.Fatalf("undefined is not %v", o)
		}
	}
	if !anlStrictEq(nil, nil) || anlStrictEq(nil, 0.0) {
		t.Fatal("null === null only")
	}
}

func TestP3xAnlToNumberOfNullUndefinedAndObjects(t *testing.T) {
	if anlToNumber(nil) != 0 {
		t.Fatalf("Number(null) is 0, got %v", anlToNumber(nil))
	}
	if !math.IsNaN(anlToNumber(anlUndef)) {
		t.Fatal("Number(undefined) is NaN")
	}
	if !math.IsNaN(anlToNumber(map[string]any{})) {
		t.Fatal("Number({}) is NaN")
	}
	if anlToNumber(2.5) != 2.5 {
		t.Fatal("a number is itself")
	}
}

func TestP3xAnlPutKeyKeepsTheRecordedOrder(t *testing.T) {
	m := map[string]any{"b": 1.0, "a": 2.0}
	recordKeyOrder(m, []string{"b", "a"})
	anlPutKey(m, "c", 3.0)
	if got := jsKeys(m); !reflect.DeepEqual(got, []string{"b", "a", "c"}) {
		t.Fatalf("a new key goes last, after the recorded order: %v", got)
	}
	anlPutKey(m, "b", 9.0)
	if got := jsKeys(m); !reflect.DeepEqual(got, []string{"b", "a", "c"}) || m["b"] != 9.0 {
		t.Fatalf("an overwritten key keeps its place: %v", got)
	}
}
