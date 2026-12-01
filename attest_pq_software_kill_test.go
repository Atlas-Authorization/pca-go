package pca

import (
	"math"
	"testing"
)

// attest_pq_software.go pqStatementMessage: a body with no canonical form is an error, not a bare domain prefix.
func TestPqStatementMessageRejectsNonCanonical(t *testing.T) {
	if b, err := pqStatementMessage(map[string]any{"a": math.NaN()}); err == nil {
		t.Fatalf("expected error, got %q", b)
	}
}

// attest_pq_software.go CreatePqSoftwareVerifier: a configured DeriveIdentity is used instead of the default.
func TestPqSoftwareCustomDeriveIdentityUsed(t *testing.T) {
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", fill(32, 9))
	if err != nil {
		t.Fatal(err)
	}
	att, err := CreatePqSoftwareAttestor("ml-dsa-65", pq, nil)
	if err != nil {
		t.Fatal(err)
	}
	exp := ExpectedAttestationBinding{HolderPub: "h", GrantRef: "g", Epoch: 3, Nonce: attTestNonce}
	st, err := att.Attest(PqAttestationClaims{Measurement: "aa", WeightsDigest: "w", ModelID: "m", Operator: "op", HolderPub: "h", GrantRef: "g", Epoch: 3, Nonce: attTestNonce})
	if err != nil {
		t.Fatal(err)
	}
	v, err := CreatePqSoftwareVerifier(PqSoftwareVerifierOptions{
		TrustedPqPublicKeys: []string{att.PqPublicKey},
		Policy: PqSoftwarePolicy{Measurements: []string{"aa"},
			DeriveIdentity: func(map[string]any) MeasuredIdentity { return MeasuredIdentity{ModelID: "custom-model"} }},
		ResolveEvidence: func(_, _ map[string]any) map[string]any { return st },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := v.VerifyHardware(nil, nil, 0, exp)
	if !r.OK || r.Measured["model_id"] != "custom-model" {
		t.Fatalf("%+v", r)
	}
}
