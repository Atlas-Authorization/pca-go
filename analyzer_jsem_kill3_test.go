package pca

import "testing"

// `===` between a boolean and anything else is false, whatever the other side's zero value is; two booleans compare by value.
func TestM3xAnlStrictEqBooleans(t *testing.T) {
	cases := []struct {
		name string
		a, b any
		want bool
	}{
		{"true true", true, true, true},
		{"false false", false, false, true},
		{"true false", true, false, false},
		{"false true", false, true, false},
		{"false vs zero", false, 0.0, false},
		{"zero vs false", 0.0, false, false},
		{"false vs empty string", false, "", false},
		{"empty string vs false", "", false, false},
		{"true vs one", true, 1.0, false},
		{"one vs true", 1.0, true, false},
	}
	for _, c := range cases {
		if got := anlStrictEq(c.a, c.b); got != c.want {
			t.Errorf("%s: anlStrictEq(%v, %v) = %v, want %v", c.name, c.a, c.b, got, c.want)
		}
	}
}
