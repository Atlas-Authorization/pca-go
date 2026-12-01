package pca

import (
	"bytes"
	"math"
	"testing"
)

func ixakVerdict(t *testing.T, score float64, suite *SuiteOpts) (*KeyPair, map[string]any) {
	t.Helper()
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	v, err := SignJudgeVerdict(kp, map[string]any{"actionDigest": "ad", "goalCommitment": "gc", "faithful": true, "score": score}, suite)
	if err != nil {
		t.Fatal(err)
	}
	return kp, v
}

func ixakPq(t *testing.T) (*SuiteOpts, string) {
	t.Helper()
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &SuiteOpts{Alg: "ml-dsa-65", Pq: pq}, pq.Public
}

var ixakExpected = map[string]any{"actionDigest": "ad", "goalCommitment": "gc"}

func TestIxAtQuantizeScoreNegativeZero(t *testing.T) {
	if q := IntentQuantizeScore(math.Copysign(0, -1)); q != 0 || math.Signbit(q) {
		t.Fatalf("got %v", q)
	}
}

func TestIxAtJudgeMessageRefusesUncanonicalBody(t *testing.T) {
	v := map[string]any{"actionDigest": "\xed\xa0\x80", "goalCommitment": "gc", "faithful": true, "score": 0.5}
	if b, ok := ixAtJudgeMessage(v); ok || b != nil {
		t.Fatalf("got %v %v", b, ok)
	}
}

func TestIxAtVerifyJudgeVerdictScoreBounds(t *testing.T) {
	for _, s := range []float64{0, 0.5, 1} {
		_, v := ixakVerdict(t, s, nil)
		if !IntentVerifyJudgeVerdict(v, ixakExpected, nil) {
			t.Errorf("score %v refused", s)
		}
	}
	// a score outside [0, 1] quantizes to the same signed message, so only the range check refuses it
	_, zero := ixakVerdict(t, 0, nil)
	for _, bad := range []any{math.NaN(), math.Inf(1), math.Inf(-1), -0.5, "0", nil} {
		v := map[string]any{}
		for k, x := range zero {
			v[k] = x
		}
		v["score"] = bad
		if IntentVerifyJudgeVerdict(v, ixakExpected, nil) {
			t.Errorf("score %v accepted", bad)
		}
	}
	_, one := ixakVerdict(t, 1, nil)
	one["score"] = 1.5
	if IntentVerifyJudgeVerdict(one, ixakExpected, nil) {
		t.Error("score 1.5 accepted")
	}
}

func TestIxAtVerifyJudgeVerdictNeedsAKeyShapedJudge(t *testing.T) {
	suite, pk := ixakPq(t)
	kp, v := ixakVerdict(t, 0.5, suite)
	pins := map[string]any{"pqPins": map[string]any{kp.Public: pk}}
	if !IntentVerifyJudgeVerdict(v, ixakExpected, pins) {
		t.Fatal("a pinned post-quantum verdict was refused")
	}
	v["judge"] = "x"
	pins = map[string]any{"pqPins": map[string]any{"x": pk}}
	if IntentVerifyJudgeVerdict(v, ixakExpected, pins) {
		t.Fatal("a judge that is not a 32-byte key was accepted")
	}
}

func ixakCal(alpha float64, scores ...float64) map[string]any {
	samples := []any{}
	for _, s := range scores {
		samples = append(samples, map[string]any{"faithful": false, "score": s})
	}
	return map[string]any{"alpha": alpha, "samples": samples}
}

func TestIxAtConformalThresholdIgnoresNonFinite(t *testing.T) {
	if got := IntentConformalThreshold(ixakCal(0.5, math.Inf(-1), 0.3, 0.7)); got != 0.7 {
		t.Errorf("-Inf score counted: %v", got)
	}
	// a non-finite alpha is the default 1: the smallest unfaithful score
	if got := IntentConformalThreshold(ixakCal(math.Inf(-1), 0.3, 0.7)); got != 0.3 {
		t.Errorf("-Inf alpha: %v", got)
	}
}

func TestIxAtAttestationForwardsPqPins(t *testing.T) {
	suite, pk := ixakPq(t)
	kp, v := ixakVerdict(t, 0.5, suite)
	input := map[string]any{"intentRef": "r", "mapDigest": "m", "actionDigest": "ad", "goalCommitment": "gc"}
	opts := map[string]any{"judgeKeys": []any{kp.Public}, "k": 1.0, "pqPins": map[string]any{kp.Public: pk}}
	att, err := IntentConformanceAttestation(input, []any{v}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if att["ok"] != true || att["agree_count"] != 1.0 {
		t.Fatalf("att %v", att)
	}
}

func TestIxAtCheckConformanceReportsAPanelFailure(t *testing.T) {
	out, err := IntentCheckConformance(func(map[string]any) []any { ixFail("boom"); return nil }, map[string]any{}, map[string]any{})
	if err == nil || out != nil {
		t.Fatalf("got %v %v", out, err)
	}
}
