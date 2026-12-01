package pca

import (
	"reflect"
	"testing"
)

func p3xCaveats(cs ...map[string]any) any {
	l := []any{}
	for _, c := range cs {
		l = append(l, c)
	}
	return l
}

func TestP3xCoreCaveatNumericBoundaries(t *testing.T) {
	if r := anlAnalyzeCaveats(p3xCaveats(map[string]any{"type": "rate", "max": 1.0, "per_secs": 1.0})); r["sat"] != true {
		t.Fatalf("rate.max 1 allows one action: %v", r)
	}
	r := anlAnalyzeCaveats(p3xCaveats(map[string]any{"type": "rate", "max": 0.0, "per_secs": 1.0}))
	if r["sat"] != false || r["reason"] != "rate.max 0 < 1 forbids every action" {
		t.Fatalf("rate.max 0: %v", r)
	}
	r = anlAnalyzeCaveats(p3xCaveats(map[string]any{"type": "max_blast_radius", "max": "x"}))
	if r["sat"] != false || r["reason"] != "max_blast_radius.max is not a finite number" {
		t.Fatalf("a non-numeric max: %v", r)
	}
	if r := anlAnalyzeCaveats(p3xCaveats(map[string]any{"type": "max_blast_radius", "max": 0.0})); r["sat"] != true {
		t.Fatalf("max_blast_radius.max 0 is allowed: %v", r)
	}
	r = anlAnalyzeCaveats(p3xCaveats(map[string]any{"type": "max_blast_radius", "max": -1.0}))
	if r["sat"] != false || r["reason"] != "max_blast_radius.max < 0 forbids every action" {
		t.Fatalf("max_blast_radius.max -1: %v", r)
	}
}

func TestP3xCoreNumericCellRepsDeduplicatesThresholds(t *testing.T) {
	got := anlNumericCellReps([]float64{5, 5})
	if want := []float64{4, 5, 6}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestP3xCoreConditionUndecidableReadsEveryGroupKind(t *testing.T) {
	leaf := func(op string) map[string]any { return map[string]any{"field": "x", "op": op, "value": "v"} }
	for group, op := range map[string]string{"all_of": "like", "any_of": "matches"} {
		reasons := &anlSet{}
		anlConditionUndecidable(map[string]any{group: []any{leaf(op)}}, reasons)
		want := "`" + op + "` condition — matched by over-approximation, not enumerated exactly"
		if got := reasons.list(); len(got) != 1 || got[0] != want {
			t.Fatalf("%s: %v", group, got)
		}
	}
	reasons := &anlSet{}
	anlConditionUndecidable(map[string]any{"not": leaf("is_a")}, reasons)
	want := "`is_a` condition — matched by over-approximation, not enumerated exactly"
	if got := reasons.list(); len(got) != 1 || got[0] != want {
		t.Fatalf("not: %v", got)
	}
}

func TestP3xCoreModelReportsTheFirstUnsatisfiableMeet(t *testing.T) {
	bad := func(kind string) any { return map[string]any{"caveats": []any{map[string]any{"type": kind}}} }
	m := anlToModel(map[string]any{"meet": []any{map[string]any{}, bad("bogus1"), bad("bogus2")}})
	if m["caveatSat"] != false || m["caveatReason"] != "unknown caveat type 'bogus1' (fail closed)" {
		t.Fatalf("%v", m)
	}
}

func TestP3xCoreModelRevCapIsTheMinimumOfEveryMeet(t *testing.T) {
	capOf := func(class string) any {
		return map[string]any{"caveats": []any{map[string]any{"type": "reversibility_max", "class": class}}}
	}
	for name, pol := range map[string]map[string]any{
		"zero then one":  {"meet": []any{capOf("reversible"), capOf("rate_limited")}},
		"one then zero":  {"meet": []any{capOf("rate_limited"), capOf("reversible")}},
		"outer one":      {"caveats": capOf("rate_limited").(map[string]any)["caveats"], "meet": []any{capOf("reversible")}},
		"outer zero":     {"caveats": capOf("reversible").(map[string]any)["caveats"], "meet": []any{capOf("rate_limited")}},
	} {
		if got := anlToModel(pol)["revCap"]; got != 0 {
			t.Fatalf("%s: revCap %v", name, got)
		}
	}
}

func TestP3xCoreCollectProbesReadsExtraFieldConditions(t *testing.T) {
	pr := anlCollectProbes(map[string]any{
		"predicateSets": []any{},
		"extraFieldConditions": []any{map[string]any{"path": "action.params.x", "cond": map[string]any{"op": "eq", "value": "a"}}},
	})
	if len(pr.fields) != 1 || pr.fields[0].path != "action.params.x" {
		t.Fatalf("fields: %v", pr.fields)
	}
}

func TestP3xCoreAddVerbLiteralsInListSkipsNonStrings(t *testing.T) {
	o := &anlOrd{}
	anlAddVerbLiterals(map[string]any{"field": "action.verb", "op": "in", "value": []any{5.0, "a"}}, o)
	if !reflect.DeepEqual(o.vals, []any{"a"}) {
		t.Fatalf("%v", o.vals)
	}
}

func TestP3xCoreAsgSetKeepsOneKeyPerPath(t *testing.T) {
	asg := &anlAsg{m: map[string]any{}}
	asg.set("a", 1.0)
	asg.set("a", 2.0)
	if !reflect.DeepEqual(asg.keys, []string{"a"}) || asg.m["a"] != 2.0 {
		t.Fatalf("keys %v, m %v", asg.keys, asg.m)
	}
}

func TestP3xCoreBuildRootsReadsPathsAfterAnIgnoredOne(t *testing.T) {
	asg := &anlAsg{m: map[string]any{}}
	asg.set("foo.bar", 1.0)
	asg.set("env.z", 2.0)
	asg.set("action", 3.0)
	asg.set("subject.u", 4.0)
	roots := anlBuildRoots(&anlRep{verb: "v", resource: "r", asg: asg})
	if roots["env"].(map[string]any)["z"] != 2.0 || roots["subject"].(map[string]any)["u"] != 4.0 {
		t.Fatalf("roots: %v", roots)
	}
}

func TestP3xCoreReversibilityCapDeniesAnActionWithNoClass(t *testing.T) {
	m := map[string]any{"revCap": 1}
	if anlReversibilityOK(m, nil) || anlReversibilityOK(m, anlUndef) {
		t.Fatal("an action with no class is denied under a reversibility cap")
	}
	if !anlReversibilityOK(m, "rate_limited") || anlReversibilityOK(m, "irreversible") {
		t.Fatal("the cap admits its own class and nothing above")
	}
	if !anlReversibilityOK(map[string]any{}, nil) {
		t.Fatal("without a cap every action passes")
	}
}
