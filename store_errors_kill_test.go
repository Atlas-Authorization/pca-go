package pca

import "testing"

func TestStoreSafeIntBounds(t *testing.T) {
	cases := []struct {
		in   any
		want int64
		ok   bool
	}{
		{9007199254740991.0, 9007199254740991, true},
		{-9007199254740991.0, -9007199254740991, true},
		{9007199254740992.0, 0, false},
		{-9007199254740992.0, 0, false},
		{1.5, 0, false},
		{"7", 0, false},
	}
	for _, c := range cases {
		got, ok := storeSafeInt(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("storeSafeInt(%v) = %d,%v want %d,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}
