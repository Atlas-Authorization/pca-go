package pca

import (
	"math"
	"strings"
	"testing"
)

func ixMk2Omega() map[string]any {
	return map[string]any{"verbs": []any{map[string]any{"verb": "v", "weight": 1.0, "reversibility": "reversible",
		"dims": []any{ixKillCat(map[string]any{"kind": "exact", "value": "x"})}}}, "approximate": []any{}}
}

func ixMk2Learner(t *testing.T) *IntentLearner {
	t.Helper()
	l, err := IntentCreateLearner(ixMk2Omega(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// one positive answer on the only cell: its probability is exactly 1
func ixMk2Observed(t *testing.T) *IntentLearner {
	t.Helper()
	l := ixMk2Learner(t)
	if _, err := IntentApplyDivergence(l, map[string]any{"verb": "v", "values": map[string]any{"p": "x"}}, 1); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestIxMk2RoundHalfwayProductIsRoundedBeforeTheFraction(t *testing.T) {
	// 0.1000015 * 1e6 rounds to exactly 100001.5, while the exact product is a hair below it: JS Math.round gives 100002
	if got := ixMkPpm(0.1000015); got != 100002 {
		t.Errorf("got %v want 100002", got)
	}
}

func TestIxMk2OmegaToJSONFloorsAWeightAtOnePpm(t *testing.T) {
	o := map[string]any{"verbs": []any{
		map[string]any{"verb": "a", "weight": 0.9999999, "reversibility": "reversible", "dims": []any{}},
		map[string]any{"verb": "b", "weight": 1e-7, "reversibility": "reversible", "dims": []any{}}}}
	out, err := IntentOmegaToJSON(o)
	if err != nil {
		t.Fatal(err)
	}
	vs := ixL(out["verbs"])
	if ixM(vs[0])["w"] != 1000000.0 || ixM(vs[1])["w"] != 1.0 {
		t.Errorf("got %v %v", ixM(vs[0])["w"], ixM(vs[1])["w"])
	}
}

func TestIxMk2WrappersReturnTheirFailure(t *testing.T) {
	if out, err := IntentOmegaToJSON(map[string]any{"verbs": []any{map[string]any{"weight": "x"}}}); err == nil || out != nil {
		t.Errorf("omega: got %v %v", out, err)
	}
	if d, err := IntentMapDigest(math.Inf(1)); err == nil || d != "" {
		t.Errorf("digest: got %q %v", d, err)
	}
	if r, err := IntentApplyDivergence(nil, map[string]any{}, 1); err == nil || r != nil {
		t.Errorf("divergence: got %v %v", r, err)
	}
	if c, err := IntentCommitIntentMap(map[string]any{}, make([]byte, 32)); err == nil || c != nil || err.Error() != "KeyError: omega" {
		t.Errorf("commit: got %v %v", c, err)
	}
}

func TestIxMk2FidelityIsOneWhenNothingCanBeLost(t *testing.T) {
	m := ixMkMetricsOf(ixMk2Observed(t))
	if m["fidelity_est_ppm"] != 1000000.0 {
		t.Errorf("got %v", m["fidelity_est_ppm"])
	}
}

func TestIxMk2PriorMixCellBeyondTheIntRangeIsOutside(t *testing.T) {
	_, w := ixMkPriorMixOf(map[string]any{"beta": 0.5, "cells": []any{map[string]any{"verb": "v", "cell": float64(1 << 31), "q": 0.25}}})
	got := w(map[string]any{"verb": "v"}, func(int) bool { return true })
	if math.Abs(got-0.75) > 1e-9 {
		t.Errorf("got %v want 0.75", got)
	}
}

func TestIxMk2EmptyIntentRefHasNoPrincipal(t *testing.T) {
	m, err := IntentEmitMap(ixMk2Learner(t), "")
	if err != nil {
		t.Fatal(err)
	}
	if p := ixL(m["principals"]); len(p) != 0 {
		t.Errorf("got %v", p)
	}
	m, err = IntentEmitMap(ixMk2Learner(t), "ref")
	if err != nil {
		t.Fatal(err)
	}
	if p := ixL(m["principals"]); len(p) != 1 || p[0] != "ref" {
		t.Errorf("got %v", p)
	}
}

func TestIxMk2UnionDecayDefaultsToAQuarter(t *testing.T) {
	out, err := IntentMapLearnerOptions(map[string]any{"learner": map[string]any{"hypothesis_class": "per-verb-union/v1", "eta_ppm": 0.0,
		"tau_ppm": 1000000.0, "strategy": "disagreement", "null_mass_ppm": map[string]any{}}})
	if err != nil {
		t.Fatal(err)
	}
	hc := ixM(out["hypothesisClass"])
	if hc["decay"] != 0.25 || hc["k"] != 2.0 {
		t.Errorf("got %v", hc)
	}
}

func TestIxMk2VerifyMapRefusesACellThatIsNotAnObject(t *testing.T) {
	m, err := IntentEmitMap(ixMk2Observed(t), "ref")
	if err != nil {
		t.Fatal(err)
	}
	if r := IntentVerifyMap(m); r["ok"] != true {
		t.Fatalf("a clean map must verify: %v", r)
	}
	m["cells"] = []any{"x"}
	found := false
	for _, p := range ixL(IntentVerifyMap(m)["problems"]) {
		if ixS(p) == "replay failed: cell 0 is not an object" {
			found = true
		}
	}
	if !found {
		t.Errorf("no replay failure for a non-object cell: %v", IntentVerifyMap(m)["problems"])
	}
}

// ---- committed form ----

func ixMk2Metrics() map[string]any {
	m := map[string]any{}
	for _, k := range mapMetricFields {
		m[k] = 0.0
	}
	return m
}

func ixMk2Headers(verb string) []any {
	return []any{map[string]any{"verb": verb, "dims": []any{}}}
}

func ixMk2Cells(verb string) map[string][]any {
	return map[string][]any{verb: {map[string]any{"cell": []any{}, "p_ppm": 0.0, "in_grant": false}}}
}

func ixMk2Digest() string { return ixHashCanon(map[string]any{"a": 1.0}) }

func TestIxMk2CommitMapLeafCountBounds(t *testing.T) {
	secret := make([]byte, 32)
	cm, err := IntentCommitMap(ixMk2Headers("v"), ixMk2Cells("v"), ixMk2Metrics(), ixMk2Digest(), secret)
	if err != nil || cm.Size != 4 {
		t.Fatalf("a four-leaf map is the smallest allowed: %v %v", cm, err)
	}
	cm, err = IntentCommitMap(nil, map[string][]any{}, ixMk2Metrics(), ixMk2Digest(), secret)
	if err == nil || cm != nil || err.Error() != "commit_map: the map has too few or too many leaves" {
		t.Errorf("got %v %v", cm, err)
	}
}

func TestIxMk2CommitMapRefusals(t *testing.T) {
	secret := make([]byte, 32)
	for _, c := range []struct {
		name    string
		headers []any
		cells   map[string][]any
		digest  string
		want    string
	}{
		{"wrong cell count", ixMk2Headers("v"), map[string][]any{"v": {}}, ixMk2Digest(), "commit_map: verb v needs 1 cell leaves"},
		{"bad header", ixMk2Headers(""), ixMk2Cells(""), ixMk2Digest(), "commit_map: header.verb must be a non-empty string of at most 128 UTF-8 bytes"},
		{"bad learner digest", ixMk2Headers("v"), ixMk2Cells("v"), "x", "commit_map: learner.learner_digest must be canonical base64url (32 bytes)"},
	} {
		cm, err := IntentCommitMap(c.headers, c.cells, ixMk2Metrics(), c.digest, secret)
		if err == nil || cm != nil || err.Error() != c.want {
			t.Errorf("%s: got %v %v", c.name, cm, err)
		}
	}
}

func TestIxMk2CommitIntentMapRefusesAnOutOfRangeCellIndex(t *testing.T) {
	dim := map[string]any{"kind": "cat", "path": "action.params.a", "values": []any{
		map[string]any{"kind": "exact", "value": "x"}, map[string]any{"kind": "exact", "value": "y"}}}
	for _, idx := range []float64{2, -1, 0.5} {
		m := map[string]any{
			"omega":   map[string]any{"verbs": []any{map[string]any{"verb": "v", "dims": []any{dim}}}},
			"cells":   []any{map[string]any{"verb": "v", "cell": []any{idx}, "p_ppm": 0.0, "in_grant": false}},
			"metrics": map[string]any{}, "learner": map[string]any{}}
		cm, err := IntentCommitIntentMap(m, make([]byte, 32))
		if err == nil || cm != nil || !strings.HasPrefix(err.Error(), "commitIntentMap: cell index out of range for v") || err.Error() != "commitIntentMap: cell index out of range for v" {
			t.Errorf("index %v: got %v %v", idx, cm, err)
		}
	}
}
