package pca

import (
	"strings"
	"testing"
)

func ixKillThrows(t *testing.T, want string, f func()) {
	t.Helper()
	_, err := ixTry(func() any { f(); return nil })
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want a failure containing %q, got %v", want, err)
	}
}

func ixKillNum(lo, hi float64, dist string, cuts ...float64) map[string]any {
	cs := []any{}
	for _, c := range cuts {
		cs = append(cs, c)
	}
	return map[string]any{"kind": "num", "path": "p", "lo": lo, "hi": hi, "dist": dist, "cuts": cs}
}

func ixKillCat(values ...map[string]any) map[string]any {
	vs := []any{}
	for _, v := range values {
		vs = append(vs, v)
	}
	return map[string]any{"kind": "cat", "path": "p", "values": vs}
}

func TestIntentOmegaKillCellsAndIndexes(t *testing.T) {
	cells := ixNumCells(ixKillNum(0, 10, "uniform", 10))
	if len(cells) != 2 || cells[0] != (ixCell{0, 9}) || cells[1] != (ixCell{10, 10}) {
		t.Fatalf("a cut equal to hi is kept: %v", cells)
	}
	ixKillThrows(t, "cell index -1 out of range", func() { ixCellAt(cells, -1) })
	ixKillThrows(t, "cell index 2 out of range", func() { ixCellAt(cells, 2) })
	ixKillThrows(t, "bad index", func() { ixIdx(1.5) })
	if ixIdx(3.0) != 3 {
		t.Fatal("an integral index is accepted")
	}
	inf := 1.0
	for i := 0; i < 2000; i++ {
		inf *= 10
	}
	ixKillThrows(t, "bad index", func() { ixIdx(inf) })
}

func TestIntentOmegaKillMissingCellIndex(t *testing.T) {
	vs := map[string]any{"verb": "v", "weight": 1.0, "dims": []any{ixKillNum(0, 10, "uniform")}}
	ixKillThrows(t, "cell index missing", func() { ixEncodeCell(vs, []any{}) })
	ixKillThrows(t, "cell index missing", func() { ixRegionOfCell(vs, []any{}) })
}

func TestIntentOmegaKillCatRep(t *testing.T) {
	d := ixKillCat(map[string]any{"kind": "exact", "value": "other"}, map[string]any{"kind": "other", "value": ixOther})
	ixKillThrows(t, "cell index 2 out of range", func() { ixCatRep(d, 2) })
	if got := ixCatRep(d, 1); got != "other1" {
		t.Fatalf("the other cell needs a representative that falls in it: %q", got)
	}
}

func TestIntentOmegaKillHarmMaxEmptyCat(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "v", "reversibility": "reversible", "dims": []any{ixKillCat()}}}}
	ixKillThrows(t, "max of an empty sequence", func() { ixHarmMax(omega, ixDefaultHarm) })
}

func TestIntentOmegaKillAmountMean(t *testing.T) {
	d := ixKillNum(0, 100, "uniform")
	d["path"] = "action.params.amount"
	if got := ixDefaultHarm.dimMean(d, 0, 0); got != 1 {
		t.Fatalf("mean 0 gives harm 1: %v", got)
	}
	if got := ixDefaultHarm.dimMean(d, 0, 4); got != 1.02 {
		t.Fatalf("mean 2 gives harm 1.02: %v", got)
	}
}

func TestIntentOmegaKillQuantile(t *testing.T) {
	// a target exactly at a cell boundary belongs to the next cell
	if got := ixQuantileValue(ixKillNum(0, 10, "uniform", 5), 5); got != 5 {
		t.Fatalf("boundary target: %v", got)
	}
	// a cell spanning 4097 values uses the continuous inverse, not the exact walk
	if got := ixQuantileValue(ixKillNum(0, 4096, "loguniform"), 1.5); got != 3 {
		t.Fatalf("4097-value cell: %v", got)
	}
	// a cell far from zero with a short span still takes the exact walk
	if got := ixQuantileValue(ixKillNum(2000, 2100, "loguniform"), 4.9969e-4); got != 2000 {
		t.Fatalf("short far cell: %v", got)
	}
}

func TestIntentOmegaKillSampleOutcome(t *testing.T) {
	ixKillThrows(t, "no verbs", func() { ixSampleOutcome(map[string]any{"verbs": []any{}}, func() float64 { return 0.5 }) })
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "v", "weight": 1.0, "dims": []any{
		ixKillCat(map[string]any{"kind": "exact", "value": "a"}, map[string]any{"kind": "exact", "value": "b"}),
	}}}}
	_, o := ixSampleOutcome(omega, func() float64 { return 1.0 })
	if o["values"].(map[string]any)["p"] != "b" {
		t.Fatalf("a draw of 1.0 picks the last value: %v", o)
	}
}

func ixKillDerive(t *testing.T, field, op string, value any) map[string]any {
	t.Helper()
	pol := map[string]any{"predicates": []any{map[string]any{"verb": "x.y", "resource": "*", "where": []any{map[string]any{"field": field, "op": op, "value": value}}}}, "caveats": []any{}}
	omega := ixDeriveOmega(map[string]any{"policies": []any{pol}})
	verbs := omega["verbs"].([]any)
	dims := verbs[0].(map[string]any)["dims"].([]any)
	return dims[0].(map[string]any)
}

func TestIntentOmegaKillDerivedDomains(t *testing.T) {
	if hi := ixKillDerive(t, "action.params.n", "lte", 20.0)["hi"]; hi != 40.0 {
		t.Fatalf("hi from a cut of 20: %v", hi)
	}
	if hi := ixKillDerive(t, "action.params.n", "lte", 0.0)["hi"]; hi != 10.0 {
		t.Fatalf("hi from a cut of 0: %v", hi)
	}
	d := ixKillDerive(t, "env.hour", "exists", nil)
	if d["kind"] != "num" || d["hi"] != 23.0 {
		t.Fatalf("a field with a default domain and no literals is numeric: %v", d)
	}
	if d := ixKillDerive(t, "env.hour", "eq", "x"); d["kind"] != "cat" {
		t.Fatalf("a field with a string literal is categorical: %v", d)
	}
}

func TestIntentOmegaKillCatalogAndSlots(t *testing.T) {
	all := ixCatalogAll(nil)
	if len(all) != len(BuiltinActions) {
		t.Fatalf("catalog size %d vs %d", len(all), len(BuiltinActions))
	}
	for i, a := range BuiltinActions {
		if _, has := all[i]["amountField"]; has != (a.AmountField != "") {
			t.Fatalf("%s: amountField present=%v for %q", a.Verb, has, a.AmountField)
		}
	}
	pol := ixSlotsToPolicy(map[string]any{"verbs": []any{"a.b"}})
	pr := pol["predicates"].([]any)[0].(map[string]any)
	if _, has := pr["where"]; has {
		t.Fatalf("a slot verb without constraints has no where: %v", pr)
	}
}
