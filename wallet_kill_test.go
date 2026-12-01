package pca

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

const walletKillZ32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func walletKillAnswer() map[string]any {
	return map[string]any{
		"v": 2.0, "kind": "pca-intent-observation", "map_digest": walletKillZ32, "session": walletKillZ32, "signer": walletKillZ32,
		"question_id": "q1", "verb": "pay", "cell": map[string]any{"channel": []any{"email"}}, "y": 1.0, "source": "elicitation",
		"observed_at": 1.0, "alg": "ed25519",
		"ux": map[string]any{"tier": "tap", "rendered_digest": walletKillZ32, "canary": false},
	}
}

func TestWalletKillFrictionTaintedStopsAtFirst(t *testing.T) {
	inp := map[string]any{
		"expectedHarm": 0.0, "reversibility": "reversible",
		"provenance": []any{map[string]any{"sensitivity": "critical", "levels": []any{"web"}}, nil},
	}
	got, err := WalletFrictionFor(inp, nil)
	if err != nil || got["tier"] != "typed" {
		t.Fatalf("a tainted critical item stops the scan: %v %v", got, err)
	}
}

func TestWalletKillActionDigestPropagatesParamsError(t *testing.T) {
	a := map[string]any{"verb": "pay", "resource": "r", "reversibility_class": "reversible", "params": map[string]any{"x": math.NaN()}}
	if d, err := WalletActionDigest(a); err == nil || d != "" {
		t.Fatalf("a params error is returned with an empty digest: %q %v", d, err)
	}
}

func TestWalletKillPartialErrors(t *testing.T) {
	const exceptMsg = "partial.except must be a non-empty integer array"
	const notForMsg = "partial.notFor must be a non-empty string array"
	for _, c := range []struct {
		p    map[string]any
		want string
	}{
		{map[string]any{"path": "p", "except": []any{5.0}}, ""},
		{map[string]any{"path": "p", "except": []any{1.0, "a"}}, exceptMsg},
		{map[string]any{"path": "p", "except": []any{}}, exceptMsg},
		{map[string]any{"path": "p", "notFor": []any{"a"}}, ""},
		{map[string]any{"path": "p", "notFor": []any{}}, notForMsg},
		{map[string]any{"path": "p", "notFor": []any{"a", ""}}, notForMsg},
	} {
		if got := walletPartialError(c.p); got != c.want {
			t.Fatalf("%v: %q want %q", c.p, got, c.want)
		}
	}
}

func TestWalletKillAnswerShape(t *testing.T) {
	if e := WalletAnswerShapeError(walletKillAnswer()); e != "" {
		t.Fatalf("baseline answer: %q", e)
	}
	a := walletKillAnswer()
	a["ux"].(map[string]any)["action_digest"] = "bad"
	if e := WalletAnswerShapeError(a); e != "ux.action_digest is not canonical base64url (32 bytes)" {
		t.Fatalf("action digest: %q", e)
	}
	a = walletKillAnswer()
	ux := a["ux"].(map[string]any)
	ux["tier"], ux["hold_ms"] = "hold", float64(WalletMinHoldMs)
	if e := WalletAnswerShapeError(a); e != "" {
		t.Fatalf("a hold of exactly the minimum counts: %q", e)
	}
	ux["hold_ms"] = float64(WalletMinHoldMs - 1)
	if e := WalletAnswerShapeError(a); e != "hold tier needs hold_ms >= 2000" {
		t.Fatalf("a shorter hold: %q", e)
	}
}

func TestWalletKillVerifyAnswerMalformedBody(t *testing.T) {
	a := walletKillAnswer()
	a["verb"] = "\xed\xa0\x80"
	a["sig"] = "AAAA"
	r := WalletVerifyIntentAnswer(a, nil)
	if r["ok"] != false || r["reason"] != "malformed answer: canonicalize: lone surrogate in string" {
		t.Fatalf("an answer that cannot be canonicalized: %v", r)
	}
}

func TestWalletKillResolveCoordsNullCoordinate(t *testing.T) {
	om := &WalletOmega{Verbs: []WalletVerb{{Verb: "v", Weight: 1, Dims: []WalletDim{{Kind: "num", Path: "amount", Lo: 0, Hi: 10}}}}}
	res, err := WalletResolveCoords(om, "v", map[string]any{"amount": nil})
	if err == nil || err.Error() != "Cannot read properties of null" {
		t.Fatalf("a null coordinate throws: %v %v", res, err)
	}
}

func TestWalletKillCoordsOfBoxEmptySide(t *testing.T) {
	vs := &WalletVerb{Verb: "v", Dims: []WalletDim{{Kind: "num", Path: "amount", Lo: 0, Hi: 10, Cuts: []float64{5}}}}
	for _, box := range [][][]int{{}, {{}}} {
		if _, err := WalletCoordsOfBox(vs, box); err == nil || err.Error() != "coordsOfBox: empty side" {
			t.Fatalf("box %v: %v", box, err)
		}
	}
}

func TestWalletKillCellOfAction(t *testing.T) {
	om := &WalletOmega{Verbs: []WalletVerb{{Verb: "", Weight: 1, Dims: []WalletDim{{Kind: "num", Path: "amount", Lo: 0, Hi: 10}}}}}
	if _, _, err := WalletCellOfAction(om, nil); err == nil || err.Error() != "Cannot read properties of null" {
		t.Fatalf("null action: %v", err)
	}
	vs, idx, err := WalletCellOfAction(om, map[string]any{"values": map[string]any{"amount": 3.0}})
	if vs != nil || idx != nil || err != nil {
		t.Fatalf("an action without a verb is outside the space: %v %v %v", vs, idx, err)
	}
}

func TestWalletKillBetacf(t *testing.T) {
	for _, c := range []struct{ a, b, x, want float64 }{
		{0.25, 1, 1, 9.999999999999999e+299},
		{1, -5, 1, 0.19999999999999987},
		{1, 1, 2, -0.9999999999999999},
		{0.25, 0.25, 0.1, 1.042890275735085},
		{0.25, 0.25, 1, 42.497406113897306},
	} {
		if got := WalletBetacf(c.a, c.b, c.x); got != c.want {
			t.Fatalf("betacf(%v, %v, %v) = %v, want %v", c.a, c.b, c.x, got, c.want)
		}
	}
}

func TestWalletKillBetaIncOutsideUnitInterval(t *testing.T) {
	if v, err := WalletBetaInc(-1, 2, 3); err != nil || v != 0 {
		t.Fatalf("x below 0: %v %v", v, err)
	}
	if v, err := WalletBetaInc(1.5, 2, 3); err != nil || v != 1 {
		t.Fatalf("x above 1: %v %v", v, err)
	}
}

func TestWalletKillBetaQuantileError(t *testing.T) {
	if v, err := WalletBetaQuantile(0.5, 0, 1); err == nil || v != 0 || err.Error() != "betaInc: a and b must be > 0" {
		t.Fatalf("bad shape: %v %v", v, err)
	}
}

func TestWalletKillNoiseEstimateRefusals(t *testing.T) {
	if _, err := WalletBetaUpperExact(0.05, 1, 999999); err == nil || err.Error() != "betaUpperExact: a and b must be positive integers" {
		t.Fatalf("a + b at the limit: %v", err)
	}
	if _, err := WalletEstimateNoise(WalletNoiseCounts{}, 1); err == nil || err.Error() != "estimateNoise: deltaC must be in (0, 1)" {
		t.Fatalf("deltaC = 1: %v", err)
	}
	_, err := WalletEstimateNoise(WalletNoiseCounts{FalseNo: -5, CorrectYes: 10}, 0.05)
	if err == nil || err.Error() != "betaUpperExact: a and b must be positive integers" {
		t.Fatalf("a negative count makes the negative-rate prior invalid: %v", err)
	}
}

func TestWalletKillBoundaryNeighbours(t *testing.T) {
	om := &WalletOmega{Verbs: []WalletVerb{
		{Verb: "n", Weight: 1, Dims: []WalletDim{{Kind: "num", Path: "amount", Lo: 0, Hi: 10, Cuts: []float64{5}}}},
		{Verb: "c", Weight: 1, Dims: []WalletDim{{Kind: "cat", Path: "ch", Values: []WalletOmegaValue{{"exact", "a"}, {"exact", "b"}, {"exact", "c"}}}}},
	}}
	keys := func(verb string, idx int) []string {
		got, err := WalletBoundaryNeighbours(om, []WalletCellRef{{Verb: verb, Idx: []int{idx}}})
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, c := range got {
			out = append(out, WalletCellKey(c.Verb, c.Idx))
		}
		return out
	}
	for _, c := range []struct {
		verb string
		idx  int
		want []string
	}{
		{"n", 0, []string{"n|1"}}, {"n", 2, []string{"n|1"}}, {"n", 1, []string{"n|0", "n|2"}},
		{"c", 1, []string{"c|0", "c|2"}},
	} {
		if got := keys(c.verb, c.idx); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%s %d: %v want %v", c.verb, c.idx, got, c.want)
		}
	}
}

func walletKillCanaryCtx(rands []float64, yes []WalletCellRef) WalletCanaryCtx {
	om := &WalletOmega{Verbs: []WalletVerb{{Verb: "n", Weight: 1, Dims: []WalletDim{{Kind: "num", Path: "amount", Lo: 0, Hi: 10, Cuts: []float64{5}}}}}}
	i := 0
	return WalletCanaryCtx{
		Omega: om, Confirmed: []WalletCellRef{{Verb: "n", Idx: []int{0}}}, KnownYes: yes, Exclude: map[string]bool{},
		KnownNo: func(verb string, idx []int) string {
			if idx[0] == 1 {
				return "ceiling"
			}
			return ""
		},
		Rand: func() (float64, error) {
			if i >= len(rands) {
				return 0, errors.New("exhausted")
			}
			i++
			return rands[i-1], nil
		},
	}
}

func TestWalletKillPickCanary(t *testing.T) {
	rho := 2.0
	ctx := walletKillCanaryCtx(nil, nil)
	ctx.Rho = &rho
	if c, err := WalletPickCanary(ctx); err == nil || c != nil || err.Error() != "pickCanary: rho must be in [0, 1]" {
		t.Fatalf("rho 2: %v %v", c, err)
	}
	// one known-no and one known-yes candidate: the second draw picks the pool
	ctx = walletKillCanaryCtx([]float64{0, 0.9, 0}, []WalletCellRef{{Verb: "n", Idx: []int{2}}})
	c, err := WalletPickCanary(ctx)
	if err != nil || c == nil || c.Expected != 1 || c.Source != "confirmed-yes" || !reflect.DeepEqual(c.Idx, []int{2}) {
		t.Fatalf("pool choice: %+v %v", c, err)
	}
	// a draw of exactly 1 is clamped to the last candidate
	ctx = walletKillCanaryCtx([]float64{0, 1.0}, nil)
	c, err = WalletPickCanary(ctx)
	if err != nil || c == nil || c.Expected != 0 || c.Source != "ceiling" || !reflect.DeepEqual(c.Idx, []int{1}) {
		t.Fatalf("clamped index: %+v %v", c, err)
	}
}

func TestWalletKillAdmissionAndWindowLimits(t *testing.T) {
	m := WalletDefaultFatigue
	m.Delta = 1
	if _, err := WalletAdmissionPolicy(WalletNoiseState{}, m); err == nil || err.Error() != "admissionPolicy: delta must be in (0, 1)" {
		t.Fatalf("delta 1: %v", err)
	}
	if w, err := NewWalletSlidingWindow(1); err != nil || w == nil {
		t.Fatalf("a window of 1 ms is valid: %v", err)
	}
	if _, err := NewWalletSlidingWindow(0); err == nil || !strings.Contains(err.Error(), "positive integer") {
		t.Fatalf("a window of 0: %v", err)
	}
}
