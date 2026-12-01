package pca

import "testing"

// A candidate that panics is an error outcome; the enforced decision is still returned.
func TestK5xShadowRunShadowRecoversFromAPanickingCandidate(t *testing.T) {
	enforced := func(any) (any, error) { return "deny", nil }
	boom := ShadowCandidate{Digest: "boom", Decide: func(any) (any, error) { panic("candidate bug") }}
	got, out, err := RunShadow(map[string]any{}, enforced, []ShadowCandidate{boom})
	if err != nil || got != "deny" || len(out) != 1 || out[0]["decision"] != "error" || out[0]["diverged"] != false {
		t.Fatalf("got %v %v %v", got, out, err)
	}
}

// Each of the two decisions must be a known decision kind; a diff that carries any other value is refused even when signed.
func TestK5xShadowVerifyShadowDiffRefusesAnUnknownDecisionKind(t *testing.T) {
	k := grantsKP("shadow-k5x")
	if !VerifyShadowDiff(shadowKillDiff(t, k, nil)) {
		t.Fatal("control")
	}
	if VerifyShadowDiff(shadowKillDiff(t, k, func(m map[string]any) { m["enforced"] = "bogus"; m["widening"] = false })) {
		t.Error("an unknown enforced decision is refused")
	}
	if VerifyShadowDiff(shadowKillDiff(t, k, func(m map[string]any) { m["shadow"] = "bogus"; m["widening"] = false })) {
		t.Error("an unknown shadow decision is refused")
	}
}
