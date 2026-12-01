package pca

import "testing"

// A resolver that panics yields a fail-closed denial that names the panic.
func TestM3xPqSoftwareVerifierPanicFailsClosedWithReason(t *testing.T) {
	v, err := CreatePqSoftwareVerifier(PqSoftwareVerifierOptions{
		TrustedPqPublicKeys: []string{"pk"},
		Policy:              PqSoftwarePolicy{Measurements: []string{"m"}},
		ResolveEvidence:     func(_, _ map[string]any) map[string]any { panic("boom") },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := v.VerifyHardware(map[string]any{}, map[string]any{}, 0, ExpectedAttestationBinding{})
	if r.OK || r.Reason != "pq-software verification error (fail closed): boom" {
		t.Fatalf("got %+v", r)
	}
}
