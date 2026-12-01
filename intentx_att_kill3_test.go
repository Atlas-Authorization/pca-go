package pca

import "testing"

func TestP1xIntentVerifyJudgeVerdictMeasurementMustBeAString(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	v, err := SignJudgeVerdict(kp, map[string]any{"actionDigest": "ad", "goalCommitment": "gc", "faithful": true, "score": 0.5, "judgeMeasurement": "5"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !IntentVerifyJudgeVerdict(v, ixakExpected, nil) {
		t.Fatal("control: the signed verdict was refused")
	}
	// a number prints as the signed text, so only the type check refuses it
	v["judgeMeasurement"] = 5.0
	if IntentVerifyJudgeVerdict(v, ixakExpected, nil) {
		t.Fatal("a non-string measurement was accepted")
	}
}

func TestP1xIntentVerifyICAttPanicsWhenTheRecomputationFails(t *testing.T) {
	input := map[string]any{"intentRef": "r", "mapDigest": "m", "actionDigest": "ad", "goalCommitment": "gc"}
	opts := map[string]any{"judgeKeys": []any{}, "k": 1.0, "calibration": map[string]any{"alpha": 0.5}}
	defer func() {
		if recover() == nil {
			t.Fatal("a recomputation that cannot run must not return a verdict")
		}
	}()
	IntentVerifyICAtt(map[string]any{}, input, nil, opts)
}
