package pca

import "testing"

// A panic inside verification is reported as a denied, malformed artifact with no group alg, never propagated.
func TestP8xVerifyHybridFrostCosignRecoversAPanic(t *testing.T) {
	old := frostCosignResolveAlg
	frostCosignResolveAlg = func(any, bool) (string, bool) { panic("boom") }
	defer func() { frostCosignResolveAlg = old }()
	gpk := ""
	for i := 0; i < 43; i++ {
		gpk += "A"
	}
	v := VerifyHybridFrostCosign(map[string]any{"sig": "x"}, []byte("m"), gpk, nil, VerifyHybridFrostOptions{})
	if v.OK || v.Reason != "malformed artifact" || v.GroupAlg != "" {
		t.Fatalf("verdict = %+v", v)
	}
}
