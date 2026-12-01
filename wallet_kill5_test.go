package pca

import (
	"math"
	"reflect"
	"testing"
)

func TestP2xWalletCoordsOfBoxUnorderedNumericSide(t *testing.T) {
	vs := &WalletVerb{Verb: "v", Dims: []WalletDim{{Kind: "num", Path: "amount", Lo: 0, Hi: 10, Cuts: []float64{3, 6}}}}
	got, err := WalletCoordsOfBox(vs, [][]int{{3, 1, 2}})
	if err != nil || !reflect.DeepEqual(got["amount"], []any{wN(1), wN(3)}) {
		t.Fatalf("a descending then ascending side: %v %v", got, err)
	}
	got, err = WalletCoordsOfBox(vs, [][]int{{2, 1}})
	if err != nil || !reflect.DeepEqual(got["amount"], []any{wN(1), wN(2)}) {
		t.Fatalf("a descending side: %v %v", got, err)
	}
	if _, err = WalletCoordsOfBox(vs, [][]int{{1, 3}}); err == nil || err.Error() != "coordsOfBox: numeric side of amount is not contiguous" {
		t.Fatalf("a gap: %v", err)
	}
}

func TestP2xWalletEstimateNoiseDeltaAndClopperPearsonErrors(t *testing.T) {
	if _, err := WalletEstimateNoise(WalletNoiseCounts{}, 0); err == nil || err.Error() != "estimateNoise: deltaC must be in (0, 1)" {
		t.Errorf("deltaC = 0: %v", err)
	}
	// more false answers than known answers: the exact interval has no such sample
	e, err := WalletEstimateNoise(WalletNoiseCounts{FalseYes: 5, CorrectNo: -3}, 0.05)
	if err == nil || err.Error() != "clopperPearsonUpper: need integers 0 <= k <= n" {
		t.Errorf("positive-rate interval: %v", err)
	}
	if e.Asked != 2 {
		t.Errorf("the estimate so far is returned with the error: %+v", e)
	}
	if _, err = WalletEstimateNoise(WalletNoiseCounts{FalseNo: 5, CorrectYes: -3}, 0.05); err == nil || err.Error() != "clopperPearsonUpper: need integers 0 <= k <= n" {
		t.Errorf("negative-rate interval: %v", err)
	}
	// a single known answer on each side still gets its interval
	e, err = WalletEstimateNoise(WalletNoiseCounts{CorrectNo: 1, CorrectYes: 1}, 0.05)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ClopperPearsonUpper(0, 1, 0.05)
	if want >= 1 || e.EtaPosCP != want || e.EtaNegCP != want {
		t.Errorf("one known answer: pos %v neg %v want %v", e.EtaPosCP, e.EtaNegCP, want)
	}
	// no known answers: the interval is the whole range
	e, err = WalletEstimateNoise(WalletNoiseCounts{}, 0.05)
	if err != nil || e.EtaPosCP != 1 || e.EtaNegCP != 1 {
		t.Errorf("no answers: %+v %v", e, err)
	}
}

func TestP2xWalletPickCanaryRandErrorsAndBadCell(t *testing.T) {
	if c, err := WalletPickCanary(walletKillCanaryCtx(nil, nil)); err == nil || c != nil || err.Error() != "exhausted" {
		t.Errorf("first draw: %v %v", c, err)
	}
	yes := []WalletCellRef{{Verb: "n", Idx: []int{2}}}
	if c, err := WalletPickCanary(walletKillCanaryCtx([]float64{0}, yes)); err == nil || c != nil || err.Error() != "exhausted" {
		t.Errorf("pool draw: %v %v", c, err)
	}
	ctx := walletKillCanaryCtx([]float64{0}, nil)
	ctx.Confirmed = []WalletCellRef{{Verb: "n", Idx: []int{}}}
	if c, err := WalletPickCanary(ctx); err == nil || c != nil || err.Error() != "boundaryNeighbours: a cell index is too short" {
		t.Errorf("short cell index: %v %v", c, err)
	}
}

func TestP2xWalletEtaUnderLoadDomain(t *testing.T) {
	if v, err := WalletEtaUnderLoad(0.1, 0.005, 0); err != nil || v != 0.1 {
		t.Errorf("no recent questions: %v %v", v, err)
	}
	if v, err := WalletEtaUnderLoad(0.4, 0.5, 4); err != nil || v != 0.5 {
		t.Errorf("capped at one half: %v %v", v, err)
	}
	for _, a := range [][3]float64{{-0.1, 0.005, 1}, {0.1, -0.005, 1}, {0.1, 0.005, 1.5}, {0.1, 0.005, -1}} {
		if v, err := WalletEtaUnderLoad(a[0], a[1], a[2]); v != 0 || err == nil || err.Error() != "etaUnderLoad: bad arguments" {
			t.Errorf("%v: %v %v", a, v, err)
		}
	}
}

func TestP2xWalletIsFiniteExcludesBothInfinities(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{{1.5, true}, {0.0, true}, {math.NaN(), false}, {math.Inf(1), false}, {math.Inf(-1), false}, {"1", false}, {nil, false}} {
		if got := wIsFinite(c.v); got != c.want {
			t.Errorf("%v: %v", c.v, got)
		}
	}
}

func TestP2xWalletFrictionHarmMustBeAKnownNonNegativeNumber(t *testing.T) {
	unknown := func(inp map[string]any) bool {
		got, err := WalletFrictionFor(inp, nil)
		if err != nil {
			t.Fatal(err)
		}
		return got["tier"] == "device" && reflect.DeepEqual(got["rules"], []any{"harm-unknown"})
	}
	mk := func(h any, has bool) map[string]any {
		m := map[string]any{"reversibility": "reversible"}
		if has {
			m["expectedHarm"] = h
		}
		return m
	}
	for name, inp := range map[string]map[string]any{
		"missing": mk(nil, false), "string": mk("x", true), "nan": mk(math.NaN(), true), "inf": mk(math.Inf(1), true), "negative": mk(-1.0, true),
	} {
		if !unknown(inp) {
			t.Errorf("%s harm must be refused as harm-unknown", name)
		}
	}
	for _, h := range []float64{0, 0.5} {
		if unknown(mk(h, true)) {
			t.Errorf("harm %v is a known harm", h)
		}
	}
}

func TestP2xWalletFrictionScansPastANonCriticalItem(t *testing.T) {
	inp := map[string]any{
		"expectedHarm": 0.0, "reversibility": "reversible",
		"provenance": []any{map[string]any{"sensitivity": "low"}, 5.0, map[string]any{"sensitivity": "critical", "levels": []any{"web"}}},
	}
	got, err := WalletFrictionFor(inp, nil)
	if err != nil || got["tier"] != "typed" || !reflect.DeepEqual(got["rules"], []any{"tainted-critical"}) {
		t.Fatalf("a critical item after a non-critical one: %v %v", got, err)
	}
}

func TestP2xWalletActionDigestNeedsEveryMember(t *testing.T) {
	full := map[string]any{"verb": "pay", "resource": "r", "reversibility_class": "reversible"}
	for _, k := range []string{"verb", "resource", "reversibility_class"} {
		a := map[string]any{}
		for kk, v := range full {
			if kk != k {
				a[kk] = v
			}
		}
		if d, err := WalletActionDigest(a); d != "" || err == nil || err.Error() != "canonicalize: undefined" {
			t.Errorf("without %s: %q %v", k, d, err)
		}
	}
}

func TestP2xWalletAnswerAcceptsAZeroHold(t *testing.T) {
	a := walletKillAnswer()
	a["ux"].(map[string]any)["hold_ms"] = 0.0
	if e := WalletAnswerShapeError(a); e != "" {
		t.Fatalf("hold_ms 0 on a non-hold tier: %q", e)
	}
}

func TestP2xWalletBetaQuantileEndpointsAndDepth(t *testing.T) {
	if v, err := WalletBetaQuantile(0, 2, 3); err != nil || v != 0 {
		t.Errorf("q = 0: %v %v", v, err)
	}
	if v, err := WalletBetaQuantile(1, 2, 3); err != nil || v != 1 {
		t.Errorf("q = 1: %v %v", v, err)
	}
	// every midpoint down to 2^-200 still lies above the 0.001 quantile of Beta(0.01, 1), so exactly 200 halvings are visible
	want := math.Ldexp(1, -200)
	if v, err := WalletBetaQuantile(0.001, 0.01, 1); err != nil || v != want {
		t.Errorf("200 bisection steps: %v %v want %v", v, err, want)
	}
}

func TestP2xWalletComputeNoiseStateErrors(t *testing.T) {
	m := WalletDefaultFatigue
	m.DeltaC = 0
	if s, err := WalletComputeNoiseState(WalletNoiseCounts{}, 0, m); err == nil || err.Error() != "estimateNoise: deltaC must be in (0, 1)" || s != (WalletNoiseState{}) {
		t.Errorf("deltaC 0: %+v %v", s, err)
	}
	m = WalletDefaultFatigue
	if s, err := WalletComputeNoiseState(WalletNoiseCounts{}, 1.5, m); err == nil || err.Error() != "etaUnderLoad: bad arguments" || s != (WalletNoiseState{}) {
		t.Errorf("fractional recent count: %+v %v", s, err)
	}
}
