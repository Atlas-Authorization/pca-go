package pca

import "testing"

func TestP6xIsoLeapDaysAtTheEndOfACycle(t *testing.T) {
	const day = int64(86400000)
	for ms, want := range map[int64]string{
		-573372 * day: "0400-02-29T00:00:00.000Z",
		-427275 * day: "0800-02-29T00:00:00.000Z",
		-427276 * day: "0800-02-28T00:00:00.000Z",
	} {
		if got := ixIso(float64(ms), true); got != want {
			t.Fatalf("ixIso(%d) = %q, want %q", ms, got, want)
		}
	}
}

func TestP6xDiffClaimsRangeOrderingAtSharedAndCrossingEnds(t *testing.T) {
	rng := func(lo, hi float64) map[string]any {
		return map[string]any{"path": "p", "any": false, "range": []any{lo, hi}}
	}
	for name, c := range map[string]struct {
		g, s map[string]any
		want string
	}{
		"same top, lower bottom is looser":  {rng(1, 9), rng(2, 9), "looser"},
		"same top, higher bottom is tighter": {rng(2, 9), rng(1, 9), "tighter"},
		"same bottom, higher top is looser":  {rng(1, 9), rng(1, 5), "looser"},
		"same bottom, lower top is tighter":  {rng(1, 5), rng(1, 9), "tighter"},
		"partial overlap is just different":  {rng(0, 5), rng(1, 9), "different"},
		"partial overlap the other way":      {rng(1, 9), rng(0, 5), "different"},
	} {
		if got := ixKillKind(t, c.g, c.s); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestP6xDiffClaimsIgnoresVerbsNeitherReadingAllows(t *testing.T) {
	claim := func(dim map[string]any) []any {
		return []any{map[string]any{"verb": "v", "allowed": false, "boxShaped": false, "dims": []any{dim}}}
	}
	a := map[string]any{"path": "p", "any": false, "range": []any{1.0, 2.0}}
	b := map[string]any{"path": "p", "any": false, "range": []any{3.0, 4.0}}
	if out := ixDiffClaims(claim(a), claim(b), ixKillWords()); len(out) != 0 {
		t.Fatalf("a verb nobody allows has nothing to compare: %v", out)
	}
}

func TestP6xContainsAllNeedsEveryNeedle(t *testing.T) {
	if !ixContainsAll([]any{"a", "b"}, []any{"a"}) || !ixContainsAll([]any{"a"}, []any{"a"}) || !ixContainsAll([]any{"a"}, []any{}) {
		t.Fatal("a superset contains its subset")
	}
	if ixContainsAll([]any{"a"}, []any{"a", "b"}) || ixContainsAll([]any{"a", "a"}, []any{"b"}) {
		t.Fatal("a missing needle is not contained")
	}
}

func TestP6xDimTextOfAnEmptyDimensionAndUndefinedValue(t *testing.T) {
	if got := ixDimText(map[string]any{}); got != "anything" {
		t.Fatalf("got %q", got)
	}
	if got := ixFmtVal(nil, false); got != "undefined" {
		t.Fatalf("got %q", got)
	}
}
