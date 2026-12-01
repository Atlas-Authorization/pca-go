package pca

import (
	"math"
	"testing"
)

func TestKillJsemGetThrowsNameTheNullishKind(t *testing.T) {
	_, err := anlTry(func() any { return anlGet(nil, "k") })
	if err == nil || err.Error() != "cannot read properties of null (reading 'k')" {
		t.Fatalf("null: %v", err)
	}
	_, err = anlTry(func() any { return anlGet(anlUndef, "k") })
	if err == nil || err.Error() != "cannot read properties of undefined (reading 'k')" {
		t.Fatalf("undefined: %v", err)
	}
}

func TestKillJsemHasIsFalseForNonObjects(t *testing.T) {
	if anlHas("s", "k") || anlHas(nil, "k") || anlHas([]any{"k"}, "k") {
		t.Fatal("a non-object has no members")
	}
	if !anlHas(map[string]any{"k": nil}, "k") || anlHas(map[string]any{}, "k") {
		t.Fatal("object membership")
	}
}

func TestKillJsemStrThrowsOnNonString(t *testing.T) {
	if anlStr("a", "x") != "a" {
		t.Fatal("a string passes through")
	}
	_, err := anlTry(func() any { return anlStr(5.0, "x") })
	if err == nil || err.Error() != "x is not a string" {
		t.Fatalf("err: %v", err)
	}
}

func TestKillJsemSamePtr(t *testing.T) {
	m1 := map[string]any{"x": 1.0}
	m2 := map[string]any{"x": 1.0}
	s := []any{1.0, 2.0}
	s2 := []any{1.0, 2.0}
	cases := []struct {
		name string
		a, b any
		want bool
	}{
		{"same map", m1, m1, true},
		{"equal maps", m1, m2, false},
		{"same slice", s, s, true},
		{"equal slices", s, s2, false},
		{"same backing, different length", s, s[:1], false},
		{"map and slice", m1, s, false},
		{"strings", "a", "a", false},
		{"numbers", 1.0, 1.0, false},
	}
	for _, c := range cases {
		if got := anlSamePtr(c.a, c.b); got != c.want {
			t.Fatalf("%s: got %v", c.name, got)
		}
	}
}

func TestKillJsemToNumber(t *testing.T) {
	if anlToNumber(true) != 1 || anlToNumber(false) != 0 {
		t.Fatal("booleans")
	}
	if anlToNumber([]any{}) != 0 {
		t.Fatal("empty array")
	}
	if anlToNumber([]any{5.0}) != 5 || anlToNumber([]any{"7"}) != 7 || anlToNumber([]any{[]any{3.0}}) != 3 {
		t.Fatal("single element array")
	}
	if !math.IsNaN(anlToNumber([]any{1.0, 2.0})) {
		t.Fatal("longer array is NaN")
	}
}

func TestKillJsemStringOrdering(t *testing.T) {
	if !anlGt("b", "a") || anlGt("a", "a") || anlGt("a", "b") {
		t.Fatal("anlGt on strings")
	}
	if !anlLt("a", "b") || anlLt("a", "a") || anlLt("b", "a") {
		t.Fatal("anlLt on strings")
	}
	// only two strings compare as strings; a number against a string is numeric (NaN, so false)
	if anlLt(5.0, "x") || anlGt("x", 5.0) {
		t.Fatal("mixed operands are numeric")
	}
}

func TestKillJsemJSON(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{nil, "null"},
		{true, "true"},
		{false, "false"},
		{[]any{anlUndef, 1.0}, "[null,1]"},
		{map[string]any{"a": anlUndef, "b": 1.0}, `{"b":1}`},
		{anlUndef, "null"},
		{math.Inf(1), "null"},
		{math.Inf(-1), "null"},
		{math.NaN(), "null"},
		{2.5, "2.5"},
	}
	for _, c := range cases {
		if got := anlJSON(c.in); got != c.want {
			t.Fatalf("%v: got %s want %s", c.in, got, c.want)
		}
	}
}
