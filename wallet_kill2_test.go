package pca

import (
	"math"
	"strings"
	"testing"
)

func TestN8yWalletWorstProvenanceNotIterable(t *testing.T) {
	s, err := WalletWorstProvenance(5.0)
	if s != "" || err == nil || err.Error() != "levels is not iterable" {
		t.Fatalf("got %q %v", s, err)
	}
}

func TestN8yWalletFrictionProvenanceErrors(t *testing.T) {
	base := func(prov any) map[string]any {
		return map[string]any{"expectedHarm": 0.0, "reversibility": "reversible", "provenance": prov}
	}
	for _, c := range []struct {
		prov any
		want string
	}{
		{[]any{nil}, "Cannot read properties of null"},
		{[]any{map[string]any{"sensitivity": "critical", "levels": 5.0}}, "levels is not iterable"},
		{5.0, "provenance is not iterable"},
	} {
		got, err := WalletFrictionFor(base(c.prov), nil)
		if err == nil || err.Error() != c.want || got != nil {
			t.Errorf("%v: got %v %v want %q", c.prov, got, err, c.want)
		}
	}
}

func TestN8yWalletActionValuesWithoutParams(t *testing.T) {
	got, err := WalletActionValues(map[string]any{"verb": "v"})
	if got != nil || err == nil || err.Error() != "Cannot convert undefined or null to object" {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestN8yWalletPartialPathErrors(t *testing.T) {
	const want = "partial.path must be a non-empty string"
	for _, p := range []any{5.0, map[string]any{"path": ""}, map[string]any{"path": 3.0}, map[string]any{}} {
		if got := walletPartialError(p); got != want {
			t.Errorf("%v: %q", p, got)
		}
	}
}

func TestN8yWalletAnswerUxMembers(t *testing.T) {
	for _, c := range []struct {
		key  string
		val  any
		want string
	}{
		{"typed_digest", "bad", "ux.typed_digest is not canonical base64url (32 bytes)"},
		{"hold_ms", -1.0, "ux.hold_ms must be a non-negative integer"},
		{"hold_ms", 1.5, "ux.hold_ms must be a non-negative integer"},
		{"consent_for_action", "yes", "ux.consent_for_action must be a boolean"},
	} {
		a := walletKillAnswer()
		a["ux"].(map[string]any)[c.key] = c.val
		if got := WalletAnswerShapeError(a); got != c.want {
			t.Errorf("%s=%v: got %q want %q", c.key, c.val, got, c.want)
		}
	}
}

func TestN8yWalletSignAnswerCanonicalizeError(t *testing.T) {
	a := walletKillAnswer()
	a["verb"] = "\xed\xa0\x80"
	out, err := WalletSignIntentAnswer(a, make([]byte, 32))
	if err == nil || out != nil || !strings.Contains(err.Error(), "lone surrogate") {
		t.Fatalf("got %v %v", out, err)
	}
}

func n8yWalletCatOmega(values ...string) *WalletOmega {
	vals := make([]WalletOmegaValue, len(values))
	for i, v := range values {
		vals[i] = WalletOmegaValue{"exact", v}
	}
	return &WalletOmega{Verbs: []WalletVerb{{Verb: "v", Weight: 1, Dims: []WalletDim{{Kind: "cat", Path: "ch", Values: vals}}}}}
}

func TestN8yWalletResolveCoordsRefusals(t *testing.T) {
	om := n8yWalletCatOmega("a", "a")
	if res, err := WalletResolveCoords(om, "v", nil); err == nil || err.Error() != "Cannot convert undefined or null to object" {
		t.Fatalf("null coordinates: %v %v", res, err)
	}
	if _, err := WalletResolveCoords(om, "v", map[string]any{"ch": "a"}); err == nil || err.Error() != "c.every is not a function" {
		t.Fatalf("a categorical coordinate that is not a list: %v", err)
	}
	res, err := WalletResolveCoords(om, "v", map[string]any{"ch": []any{"a"}})
	if err != nil || res.OK || !strings.Contains(res.Reason, "names two cells of ch") {
		t.Fatalf("a value naming two cells: %+v %v", res, err)
	}
}

func TestN8yWalletBetaQuantileOutOfRange(t *testing.T) {
	for _, q := range []float64{-0.5, 1.5} {
		if v, err := WalletBetaQuantile(q, 1, 1); v != 0 || err == nil || err.Error() != "betaQuantile: q must be in [0, 1]" {
			t.Fatalf("q=%v: %v %v", q, v, err)
		}
	}
}

func TestN8yWalletBetaIncBranchChoice(t *testing.T) {
	// at the threshold (a+1)/(a+b+2) the symmetric branch is used
	if v, err := WalletBetaInc(0.5, 1, 1); err != nil || math.Abs(v-0.4999999999999991) > 7e-16 {
		t.Fatalf("threshold: %v %v", v, err)
	}
	// between (a+1)/(a+b+2) and (a+1)/(a+b+1) the symmetric branch is still used
	if v, err := WalletBetaInc(0.35416666666666663, 2, 5); err != nil || math.Abs(v-0.6886759397097236) > 1e-15 {
		t.Fatalf("between thresholds: %v %v", v, err)
	}
}

func TestN8yWalletBetaUpperExactDomain(t *testing.T) {
	if _, err := WalletBetaUpperExact(0.05, 1, 3); err != nil {
		t.Fatalf("a = 1: %v", err)
	}
	if _, err := WalletBetaUpperExact(0.05, 3, 1); err != nil {
		t.Fatalf("b = 1: %v", err)
	}
	if v, err := WalletBetaUpperExact(0.05, 0.5, 1); v != 0 || err == nil {
		t.Fatalf("a non-integer: %v %v", v, err)
	}
}

func TestN8yWalletEstimateNoisePositiveRatePrior(t *testing.T) {
	_, err := WalletEstimateNoise(WalletNoiseCounts{FalseYes: -5, CorrectNo: 10}, 0.05)
	if err == nil || err.Error() != "betaUpperExact: a and b must be positive integers" {
		t.Fatalf("a negative count makes the positive-rate prior invalid: %v", err)
	}
}

func TestN8yWalletBoundaryNeighboursShortIndex(t *testing.T) {
	om := &WalletOmega{Verbs: []WalletVerb{{Verb: "n", Weight: 1, Dims: []WalletDim{{Kind: "num", Path: "amount", Lo: 0, Hi: 10, Cuts: []float64{5}}}}}}
	_, err := WalletBoundaryNeighbours(om, []WalletCellRef{{Verb: "n", Idx: []int{}}})
	if err == nil || err.Error() != "boundaryNeighbours: a cell index is too short" {
		t.Fatalf("got %v", err)
	}
}

func TestN8yWalletFreezeAtStopBoundary(t *testing.T) {
	m := WalletDefaultFatigue
	m.FreezeOn, m.BetaF, m.EtaStop = "mean", 0, 0.1
	s, err := WalletComputeNoiseState(WalletNoiseCounts{}, 0, m)
	if err != nil || s.EtaPos != 0.1 || s.Frozen {
		t.Fatalf("a mean exactly at the stop level is not frozen: %+v %v", s, err)
	}
}

func TestN8yWalletAdmissionDoubleConfirmNeedsPositiveBound(t *testing.T) {
	a, err := WalletAdmissionPolicy(WalletNoiseState{EtaPosBar: 0, EtaNegBar: 0.2}, WalletDefaultFatigue)
	if err != nil || a.DoubleConfirmIrreversible {
		t.Fatalf("a zero bound: %+v %v", a, err)
	}
	a, err = WalletAdmissionPolicy(WalletNoiseState{EtaPosBar: 0.2, EtaNegBar: 0.2}, WalletDefaultFatigue)
	if err != nil || !a.DoubleConfirmIrreversible {
		t.Fatalf("a positive bound: %+v %v", a, err)
	}
}
