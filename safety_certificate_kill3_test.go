package pca

import "testing"

// With B_max = 0 the recomputed bound is 0, which a missing or non-numeric stated bound reads as; it is still refused.
func TestM1xSafetyVerifyRefusesAMissingBoundWhenTheRecomputedBoundIsZero(t *testing.T) {
	const want = "stated bound does not equal B_max/κ recomputed from the parameters"
	pol := l6SafetyPolicy()
	pol.BMax = 0
	for name, bound := range map[string]any{"nil": nil, "string": "0"} {
		cert, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: pol, GuardianSecret: l6SafetyKey(t)})
		if err != nil {
			t.Fatal(err)
		}
		cert["bound"] = bound
		if v := VerifySafetyCertificate(cert, SafetyVerifyOptions{}); v.OK || v.Reason != want || v.RecomputedBound != 0 {
			t.Fatalf("%s: %+v", name, v)
		}
	}
}
