package pca

import (
	"strings"
	"testing"
)

func TestP7xMkGrantDigestOmitsAbsentPredicates(t *testing.T) {
	got, err := IntentGrantDigest(map[string]any{"caveats": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	want := ixHashCanon(map[string]any{"d": "atlas-pca/intent-grant/v1", "g": map[string]any{"caveats": []any{}}})
	if got != want {
		t.Errorf("a grant without predicates must hash with no predicates member: got %s want %s", got, want)
	}
}

func TestP7xMkPriorMixAcceptsAZeroProbability(t *testing.T) {
	_, err := ixTry(func() any {
		ixMkPriorMixOf(map[string]any{"beta": 0.5, "cells": []any{map[string]any{"verb": "v", "cell": 0.0, "q": 0.0}}})
		return nil
	})
	if err != nil {
		t.Fatalf("q = 0 is inside [0, 1]: %v", err)
	}
}

func TestP7xMkCreateLearnerReturnsItsFailure(t *testing.T) {
	bad := map[string]any{"priorMix": map[string]any{"beta": 0.5, "cells": []any{map[string]any{"verb": "v", "cell": 0.0, "q": 1.5}}}}
	l, err := IntentCreateLearner(ixMk2Omega(), bad)
	if err == nil || l != nil || !strings.Contains(err.Error(), "priorMix cells need q in [0, 1]") {
		t.Fatalf("got %v %v", l, err)
	}
	l, err = IntentCreateLearner(ixMk2Omega(), map[string]any{})
	if err != nil || l == nil {
		t.Fatalf("a plain learner builds: %v %v", l, err)
	}
}

func TestP7xMkEmitWritesTheNoiseRatesWhenOnlyOneIsSet(t *testing.T) {
	for _, key := range []string{"etaPos", "etaNeg"} {
		l, err := IntentCreateLearner(ixMk2Omega(), map[string]any{key: 0.1})
		if err != nil {
			t.Fatal(err)
		}
		m, err := IntentEmitMap(l, "ref")
		if err != nil {
			t.Fatal(err)
		}
		noise, ok := ixM(m["learner"])["noise"].(map[string]any)
		if !ok {
			t.Fatalf("%s: no noise member in %v", key, m["learner"])
		}
		pos, neg := 100000.0, 0.0
		if key == "etaNeg" {
			pos, neg = 0.0, 100000.0
		}
		if noise["eta_pos_ppm"] != pos || noise["eta_neg_ppm"] != neg {
			t.Errorf("%s: got %v", key, noise)
		}
	}
}

func TestP7xMkLearnerOptionsKeepsASingleAnchor(t *testing.T) {
	pol := map[string]any{"predicates": []any{}}
	out, err := IntentMapLearnerOptions(map[string]any{"learner": map[string]any{"hypothesis_class": "per-verb-union/v1", "eta_ppm": 0.0,
		"tau_ppm": 1000000.0, "strategy": "disagreement", "null_mass_ppm": map[string]any{},
		"anchors": []any{map[string]any{"policy": pol, "lambda_milli": 500.0}}}})
	if err != nil {
		t.Fatal(err)
	}
	as := ixL(out["anchors"])
	if len(as) != 1 || ixM(as[0])["lambda"] != 0.5 {
		t.Errorf("got %v", out["anchors"])
	}
}

func TestP7xMkLearnerFromMapRebuildsOrFails(t *testing.T) {
	m, err := IntentEmitMap(ixMk2Observed(t), "ref")
	if err != nil {
		t.Fatal(err)
	}
	l, err := IntentLearnerFromMap(m)
	if err != nil || l == nil {
		t.Fatalf("a clean map rebuilds: %v %v", l, err)
	}
	delete(m, "omega")
	l, err = IntentLearnerFromMap(m)
	if err == nil || l != nil || err.Error() != "KeyError: omega" {
		t.Fatalf("got %v %v", l, err)
	}
}

func TestP7xMkVerifyMapNamesAMetricsBlockThatIsNotAnObject(t *testing.T) {
	m, err := IntentEmitMap(ixMk2Observed(t), "ref")
	if err != nil {
		t.Fatal(err)
	}
	m["metrics"] = "x"
	found := false
	for _, p := range ixL(IntentVerifyMap(m)["problems"]) {
		if strings.HasPrefix(ixS(p), "metric residual_risk_ppm differs (undefined claimed, ") {
			found = true
		}
	}
	if !found {
		t.Errorf("a metrics block that is not an object claims nothing: %v", IntentVerifyMap(m)["problems"])
	}
}

func TestP7xMkCommitIntentMapKeepsACutAtTheLowBound(t *testing.T) {
	dim := map[string]any{"kind": "num", "path": "action.params.total", "lo": 0.0, "hi": 5.0, "cuts": []any{0.0}}
	m := map[string]any{
		"omega": map[string]any{"verbs": []any{map[string]any{"verb": "v", "dims": []any{dim}}}},
		"cells": []any{
			map[string]any{"verb": "v", "cell": []any{0.0}, "p_ppm": 0.0, "in_grant": false},
			map[string]any{"verb": "v", "cell": []any{1.0}, "p_ppm": 0.0, "in_grant": false}},
		"metrics": ixMk2Metrics(), "learner": map[string]any{"a": 1.0}}
	cm, err := IntentCommitIntentMap(m, make([]byte, 32))
	if err != nil || cm == nil || cm.Size != 5 {
		t.Fatalf("a cut at lo splits the range in two: %v %v", cm, err)
	}
}
