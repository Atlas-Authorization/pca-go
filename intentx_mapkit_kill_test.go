package pca

import "testing"

func TestIxMkNumCellCount(t *testing.T) {
	for _, c := range []struct {
		name   string
		lo, hi float64
		cuts   []any
		want   int
	}{
		{"no cuts", 0, 5, nil, 1},
		{"cut at the low end", 0, 5, []any{0.0}, 2},
		{"cut below the range is skipped, a later one counts", 0, 5, []any{-1.0, 3.0}, 3},
		{"cut above the range is skipped", 0, 5, []any{9.0}, 1},
		{"cut at the high end", 0, 5, []any{5.0}, 2},
		{"a gap between two cuts is its own cell", 0, 5, []any{2.0, 4.0}, 5},
		{"adjacent cuts leave no gap", 0, 5, []any{2.0, 3.0}, 4},
	} {
		if got := ixMkNumCellCount(c.lo, c.hi, c.cuts); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}
