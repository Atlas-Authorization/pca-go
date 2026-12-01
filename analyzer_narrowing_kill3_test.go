package pca

import (
	"math"
	"testing"
)

func kill3AnlSpec(br float64) map[string]any {
	return map[string]any{"blastRadius": br, "reversibility": "reversible"}
}

func kill3AnlLedger(verb, outcome string, params map[string]any) map[string]any {
	return map[string]any{"source": "ledger", "outcome": outcome, "verb": verb, "resource": "r", "params": params}
}

func kill3AnlCap(field string, v float64) map[string]any {
	return map[string]any{"field": field, "op": "lte", "value": v}
}

// Findings are ordered by rank (descending) then predicate, ties keep their emission order; unreached-cap findings name the first
// verb of the predicate only when it is a real value, and rate their blast radius by it; skipped conditions emit nothing.
func TestKill3AnalyzerNarrowingFindingsAndRequests(t *testing.T) {
	policy := map[string]any{"predicates": []any{
		map[string]any{"verb": []any{nil, "a"}, "where": []any{kill3AnlCap("action.params.n", 100)}},
		map[string]any{"verb": "a", "where": []any{
			map[string]any{"field": "action.params.m", "op": "ne", "value": 100.0},
			kill3AnlCap("action.params.m", 100),
		}},
	}}
	observed := []any{
		kill3AnlLedger("a", "allowed", map[string]any{"n": 10.0, "m": 10.0}),
		kill3AnlLedger("z", "denied", map[string]any{}), kill3AnlLedger("m", "denied", map[string]any{}),
		kill3AnlLedger("a", "denied", map[string]any{}), kill3AnlLedger("a", "denied", map[string]any{}),
	}
	opts := map[string]any{"minSamples": 1.0, "catalog": map[string]any{
		"a": kill3AnlSpec(0.9), "unknown.any": kill3AnlSpec(0.2), "null": kill3AnlSpec(0.2)}}
	res := anlSuggestNarrowing(policy, observed, opts)
	fs := res["findings"].([]any)
	want := []struct {
		kind string
		pred int
	}{{"unreached-cap", 1}, {"unused-verb", 0}, {"unreached-cap", 0}}
	if len(fs) != len(want) {
		t.Fatalf("findings: %v", fs)
	}
	for i, w := range want {
		f := fs[i].(map[string]any)
		if f["kind"] != w.kind || f["predicate"] != w.pred {
			t.Fatalf("finding %d: %v", i, f)
		}
	}
	p1, p0 := fs[0].(map[string]any), fs[2].(map[string]any)
	if p1["verb"] != "a" || p1["blastRadius"] != 0.9 {
		t.Fatalf("named verb: %v", p1)
	}
	if _, has := p0["verb"]; has || p0["blastRadius"] != 0.2 {
		t.Fatalf("null first verb: %v", p0)
	}
	reqs := res["accessRequests"].([]any)
	var got []string
	for _, r := range reqs {
		got = append(got, r.(map[string]any)["verb"].(string))
	}
	if len(got) != 3 || got[0] != "a" || got[1] != "m" || got[2] != "z" || reqs[0].(map[string]any)["denied_count"] != 2 {
		t.Fatalf("access requests: %v", reqs)
	}
}

// A condition with too few samples is skipped, not the end of the predicate's conditions.
func TestKill3AnalyzerNarrowingSkippedConditionContinues(t *testing.T) {
	policy := map[string]any{"predicates": []any{
		map[string]any{"verb": "a", "where": []any{kill3AnlCap("action.params.q.r", 100), kill3AnlCap("action.params.n", 100)}},
	}}
	observed := []any{kill3AnlLedger("a", "allowed", map[string]any{"n": 10.0, "q": map[string]any{"r": 10.0}})}
	res := anlSuggestNarrowing(policy, observed, map[string]any{"minSamples": 1.0})
	fs := res["findings"].([]any)
	if len(fs) != 1 || fs[0].(map[string]any)["kind"] != "unreached-cap" {
		t.Fatalf("findings: %v", fs)
	}
}

// A request whose hash cannot be computed is refused by the signer and verifies as false (the throw is swallowed).
func TestKill3AnalyzerAccessRequestUnhashable(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	req := map[string]any{"v": 1, "kind": "pca-access-request", "x": math.NaN()}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("signing an unhashable request did not throw")
			}
		}()
		anlSignAccessRequest(req, kp)
	}()
	sv := map[string]any{"request": req, "signer": kp.Public, "sig": B64u(make([]byte, 64))}
	if anlVerifyAccessRequest(sv, nil) {
		t.Fatal("verified")
	}
}
