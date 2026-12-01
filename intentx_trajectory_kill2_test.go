package pca

import (
	"reflect"
	"testing"
)

func n6yAugOmega() map[string]any {
	return map[string]any{"approximate": false, "verbs": []any{map[string]any{"verb": "pay", "dims": []any{}}}}
}

// Cuts at exactly 0 and exactly domain_max are kept, in ascending order.
func TestN6yAugmentOmegaCutsAtTheBounds(t *testing.T) {
	psi := map[string]any{"monitors": []any{}, "accumulators": []any{map[string]any{"id": "a", "holder": map[string]any{"kind": "site_local"}, "domain_max": 100.0}}}
	opts := map[string]any{"cuts": map[string]any{"a": []any{100.0, 0.0}}}
	out := ixAugmentOmega(n6yAugOmega(), psi, opts)
	dims := ixL(ixM(ixL(out["verbs"])[0])["dims"])
	if len(dims) != 1 {
		t.Fatalf("dims %v", dims)
	}
	if got := ixM(dims[0])["cuts"]; !reflect.DeepEqual(got, []any{0.0, 100.0}) {
		t.Fatalf("cuts %#v", got)
	}
}

// An accumulator without domain_max cannot be a dimension: a named throw.
func TestN6yAugmentOmegaNeedsDomainMax(t *testing.T) {
	psi := map[string]any{"monitors": []any{}, "accumulators": []any{map[string]any{"id": "a", "holder": map[string]any{"kind": "site_local"}}}}
	defer func() {
		r := recover()
		th, ok := r.(ixThrow)
		if !ok || th.msg != "augmentOmega: accumulator 'a' needs domain_max (A_psi) to be a dimension" {
			t.Fatalf("recovered %#v", r)
		}
	}()
	ixAugmentOmega(n6yAugOmega(), psi, map[string]any{})
}

// With two monitors of the same id the first one is read.
func TestN6yLiftActionFirstMonitorOfAnIdWins(t *testing.T) {
	path := ixMonDimPrefix + "m.state"
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "v", "dims": []any{map[string]any{"path": path}}}}}
	psi := map[string]any{"monitors": []any{map[string]any{"id": "m", "kind": "never"}, map[string]any{"id": "m", "kind": "always"}}}
	cand := map[string]any{"id": "e", "verb": "v", "resource": "r", "params": map[string]any{}, "t": 1.0}
	lifted := ixLiftAction(omega, psi, []any{}, cand, nil)
	if lifted == nil || ixM(lifted["values"])[path] != "clean" {
		t.Fatalf("lifted %#v", lifted)
	}
}

// A canon dimension reads the declaration of the candidate's own verb, not the first schema verb.
func TestN6yLiftActionCanonUsesTheCandidatesVerbDeclaration(t *testing.T) {
	path := "env.canon.flag"
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "v", "dims": []any{map[string]any{"path": path}}}}}
	schema := map[string]any{"verbs": []any{
		map[string]any{"verb": "other", "params": map[string]any{}},
		map[string]any{"verb": "v", "params": map[string]any{"action.params.flag": map[string]any{"type": "boolean"}}},
	}}
	cand := map[string]any{"id": "e", "verb": "v", "resource": "r", "params": map[string]any{"flag": true}, "t": 1.0}
	lifted := ixLiftAction(omega, map[string]any{}, []any{}, cand, schema)
	if lifted == nil || ixM(lifted["values"])[path] != "true" {
		t.Fatalf("lifted %#v", lifted)
	}
}

// Untagged money parameters get accumulators ordered by verb then path, whatever the schema order.
func TestN6yDefaultAccumulatorsUntaggedOrderedByVerb(t *testing.T) {
	p := map[string]any{"action.params.amount": map[string]any{"type": "integer", "semantic": "money.amount"}}
	schema := map[string]any{"verbs": []any{map[string]any{"verb": "zeta", "params": p}, map[string]any{"verb": "alpha", "params": p}}}
	out := ixDefaultAccumulators(schema, map[string]any{"spendDomainMax": 100.0})
	if len(out) != 3 || ixM(out[0])["id"] != "spend_alpha_amount" || ixM(out[1])["id"] != "spend_zeta_amount" {
		t.Fatalf("out %v", out)
	}
}
