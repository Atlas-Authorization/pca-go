package pca

import (
	"reflect"
	"testing"
)

// analyzer_core.go anlValueKey: the key separates types, and the fresh-string sentinel has its own key.
func TestK11xCoreValueKeyByType(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
	}{
		{anlFreshString, "s:__fresh__"},
		{5.0, "number:5"},
		{"a", `string:"a"`},
		{true, "boolean:true"},
		{nil, "object:null"},
	} {
		if got := anlValueKey(c.in); got != c.want {
			t.Errorf("anlValueKey(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A policy field that is not a list normalises to an empty (non-nil) list, never a nil one.
func TestK11xCoreNormalizePolicyEmptyLists(t *testing.T) {
	got := anlNormalizePolicy(map[string]any{"predicates": "x", "vetoes": []any{1.0}})
	if !reflect.DeepEqual(got["predicates"], []any{}) {
		t.Fatalf("a non-list field is an empty list: %#v", got["predicates"])
	}
	if !reflect.DeepEqual(got["vetoes"], []any{1.0}) {
		t.Fatalf("a list field is kept: %#v", got["vetoes"])
	}
	if !reflect.DeepEqual(got["caveats"], []any{}) {
		t.Fatalf("an absent field is an empty list: %#v", got["caveats"])
	}
}

// A veto's `unless` conditions join the probe set only when there is at least one.
func TestK11xCoreProbeSetUnless(t *testing.T) {
	probe := func(veto map[string]any) []any {
		return anlProbeSet(map[string]any{"predicates": []any{}, "vetoes": []any{veto}, "tighten": []any{}, "meets": []any{}})
	}
	when := map[string]any{"verb": "x"}
	if got := probe(map[string]any{"when": when}); len(got) != 1 {
		t.Fatalf("no unless: %v", got)
	}
	if got := probe(map[string]any{"when": when, "unless": []any{}}); len(got) != 1 {
		t.Fatalf("an empty unless adds nothing: %v", got)
	}
	cond := map[string]any{"field": "action.params.q", "op": "eq", "value": 1.0}
	got := probe(map[string]any{"when": when, "unless": []any{cond}})
	if len(got) != 2 {
		t.Fatalf("a non-empty unless adds one probe: %v", got)
	}
	extra := got[1].(map[string]any)
	if extra["verb"] != "*" || !reflect.DeepEqual(extra["where"], []any{cond}) {
		t.Fatalf("the unless probe: %v", extra)
	}
}

// A nested policy whose caveats cannot hold reports its own reason when the outer caveats are fine.
func TestK11xCoreModelMeetCaveatReason(t *testing.T) {
	m := anlToModel(map[string]any{"meet": []any{map[string]any{"caveats": []any{map[string]any{"type": "expires", "at": "x"}}}}})
	if m["caveatSat"] != false || m["caveatReason"] != "expires.at is not a finite number" {
		t.Fatalf("%v", m)
	}
}

// Only a string value becomes a verb literal.
func TestK11xCoreVerbLiteralsSkipNonStrings(t *testing.T) {
	o := &anlOrd{}
	anlAddVerbLiterals(map[string]any{"field": "action.verb", "op": "eq", "value": 5.0}, o)
	if len(o.vals) != 0 {
		t.Fatalf("%v", o.vals)
	}
	anlAddVerbLiterals(map[string]any{"field": "action.verb", "op": "eq", "value": "a"}, o)
	if !reflect.DeepEqual(o.vals, []any{"a"}) {
		t.Fatalf("%v", o.vals)
	}
}

// An action whose reversibility class is exactly the cap is within it.
func TestK11xCoreReachableAtReversibilityCap(t *testing.T) {
	pol := map[string]any{
		"predicates": []any{map[string]any{"verb": "a", "resource": "*"}},
		"caveats":    []any{map[string]any{"type": "reversibility_max", "class": "reversible"}},
	}
	act := map[string]any{"verb": "a", "resource": "x", "params": map[string]any{}, "reversibilityClass": "reversible"}
	if r := anlReachable(pol, act, map[string]any{}); r["reachable"] != true {
		t.Fatalf("at the cap: %v", r)
	}
	act["reversibilityClass"] = "irreversible"
	if r := anlReachable(pol, act, map[string]any{}); r["reachable"] != false {
		t.Fatalf("above the cap: %v", r)
	}
}
