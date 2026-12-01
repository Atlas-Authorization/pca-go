package pca

import "testing"

func TestN3zSemanticThresholdSkipsNonVerdictsBeforeResolving(t *testing.T) {
	calls := 0
	att := &SemanticAttestation{Require: true, Resolve: func(map[string]any) *HardwareResult { calls++; return nil }}
	res := VerifySemanticThreshold([]any{"junk", 5.0, nil}, map[string]any{"k": float64(1), "actionDigest": "D", "goalCommitment": "g"}, att)
	if res["ok"] == true {
		t.Fatalf("no verdicts, no quorum: %v", res)
	}
	if calls != 0 {
		t.Fatalf("an entry that is not a verdict is never resolved (%d calls)", calls)
	}
}
