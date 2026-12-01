package pca

import "testing"

func TestIxFloorDivRoundsTowardsMinusInfinity(t *testing.T) {
	cases := []struct{ a, b, want int64 }{
		{-86400000, 86400000, -1}, // exact: no adjustment
		{-1, 86400000, -1},
		{7, -2, -4},
		{7, 2, 3},
	}
	for _, c := range cases {
		if got := ixFloorDiv(c.a, c.b); got != c.want {
			t.Fatalf("ixFloorDiv(%d, %d) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestIxIsoCalendar(t *testing.T) {
	const day = int64(86400000)
	cases := []struct {
		ms   int64
		want string
	}{
		{0, "1970-01-01T00:00:00.000Z"},
		{-day, "1969-12-31T00:00:00.000Z"},
		{31 * day, "1970-02-01T00:00:00.000Z"},
		{-135080 * day, "1600-03-01T00:00:00.000Z"},   // the first day of a 400-year cycle
		{-718008 * day, "0004-02-29T00:00:00.000Z"},   // day 1460 of a cycle: the leap day
		{-719528 * day, "0000-01-01T00:00:00.000Z"},   // year zero
		{-719528*day + 3723004, "0000-01-01T01:02:03.004Z"},
	}
	for _, c := range cases {
		if got := ixIso(float64(c.ms), true); got != c.want {
			t.Fatalf("ixIso(%d) = %q, want %q", c.ms, got, c.want)
		}
	}
}

func ixKillNumDim() map[string]any {
	return map[string]any{"path": "p", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{0.0}}
}

// A range cell shows its lower end as the example from the second cell on, its upper end for the first.
func TestIxRenderDimCellRepresentative(t *testing.T) {
	if got := ixRenderDimCell(ixKillNumDim(), 1); got != "any p from 1 to 10 (e.g. 1)" {
		t.Fatalf("got %q", got)
	}
}

func TestIxRenderDimCellRefusesIndexAtTheEnd(t *testing.T) {
	d := map[string]any{"path": "p", "kind": "cat", "values": []any{map[string]any{"kind": "exact", "value": "a"}}}
	defer func() {
		r := recover()
		if _, ok := r.(ixThrow); !ok {
			t.Fatalf("want an ixThrow refusal, got %v", r)
		}
	}()
	ixRenderDimCell(d, 1)
	t.Fatal("an index one past the last value must be refused")
}

func ixKillClaim(dims ...any) []any {
	return []any{map[string]any{"verb": "v", "allowed": true, "boxShaped": true, "dims": dims}}
}

func ixKillWords() ixDiffWords {
	return ixDiffWords{
		extra:   func(v string) string { return "extra " + v },
		missing: func(v string) string { return "missing " + v },
		shape:   func(v string) string { return "shape " + v },
		dim:     func(v, path, a, b string) string { return v + "/" + path + "/" + a + "/" + b },
	}
}

func ixKillKind(t *testing.T, gd, sd map[string]any) string {
	t.Helper()
	out := ixDiffClaims(ixKillClaim(gd), ixKillClaim(sd), ixKillWords())
	if len(out) != 1 {
		t.Fatalf("want one difference, got %v", out)
	}
	return out[0].(map[string]any)["kind"].(string)
}

func TestIxDiffClaimsKinds(t *testing.T) {
	rng := func(lo, hi float64) map[string]any {
		return map[string]any{"path": "p", "any": false, "range": []any{lo, hi}}
	}
	vals := func(v ...any) map[string]any { return map[string]any{"path": "p", "any": false, "values": v} }
	anyD := map[string]any{"path": "p", "any": true}

	// a range against no range is just different
	if k := ixKillKind(t, rng(1, 5), map[string]any{"path": "p", "any": false}); k != "different" {
		t.Fatalf("range vs none: %s", k)
	}
	// values against no values is just different (the empty list is not "contained")
	if k := ixKillKind(t, vals("a"), map[string]any{"path": "p", "any": true}); k != "different" {
		t.Fatalf("values vs any: %s", k)
	}
	// any against a narrower reading is looser; the other way round, or two readings that are not any, is different
	if k := ixKillKind(t, anyD, vals("x")); k != "looser" {
		t.Fatalf("any vs values: %s", k)
	}
	if k := ixKillKind(t, vals("x"), anyD); k != "different" {
		t.Fatalf("values vs any: %s", k)
	}
	if k := ixKillKind(t, map[string]any{"path": "p", "any": false}, map[string]any{"path": "p", "any": false, "values": []any{}}); k != "different" {
		t.Fatalf("neither any: %s", k)
	}
	// both ranges / both value lists keep their own ordering rules
	if k := ixKillKind(t, rng(1, 9), rng(2, 5)); k != "looser" {
		t.Fatalf("wider range: %s", k)
	}
	if k := ixKillKind(t, rng(2, 5), rng(1, 9)); k != "tighter" {
		t.Fatalf("narrower range: %s", k)
	}
	if k := ixKillKind(t, vals("a", "b"), vals("a")); k != "looser" {
		t.Fatalf("superset values: %s", k)
	}
	if k := ixKillKind(t, vals("a"), vals("a", "b")); k != "tighter" {
		t.Fatalf("subset values: %s", k)
	}
}

func TestIxRenderActionWithoutReversibilityMember(t *testing.T) {
	catalog := map[string]any{"k": map[string]any{"verb": "x.y", "description": "Do the thing.", "reversibility": "rate_limited"}}
	got := ixRenderAction(map[string]any{"verb": "x.y"}, map[string]any{}, catalog)
	if got != "The agent wants to: Do the thing [x.y, undefined]." {
		t.Fatalf("got %q", got)
	}
}

// A dimension admitted in exactly one cell still reports its range.
func TestIxClaimsOfSingleCellRange(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "pay", "dims": []any{ixKillNumDim2()}}}}
	grant := map[string]any{"predicates": []any{map[string]any{"verb": "pay", "where": []any{
		map[string]any{"field": "action.params.amount", "op": "eq", "value": 5.0}}}}}
	claims := ixClaimsOf(grant, omega)
	dims := claims[0].(map[string]any)["dims"].([]any)
	r, ok := dims[0].(map[string]any)["range"].([]any)
	if !ok || len(r) != 2 || r[0] != 5.0 || r[1] != 5.0 {
		t.Fatalf("dims %v", dims)
	}
}

func ixKillNumDim2() map[string]any {
	return map[string]any{"path": "action.params.amount", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{5.0}}
}
