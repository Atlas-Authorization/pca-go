package pca

import "testing"

// A signing failure inside Attest is returned, never swallowed into an unsigned statement.
func TestP2xPqSoftwareAttestSignFailureIsReturned(t *testing.T) {
	a := &PqSoftwareAttestor{suite: &SuiteOpts{Alg: "ed25519"}} // no Ed25519 key: signWithSuite refuses
	st, err := a.Attest(PqAttestationClaims{Measurement: "aa", HolderPub: "h", GrantRef: "g", Epoch: 3, Nonce: attTestNonce})
	if err == nil || st != nil {
		t.Fatalf("must fail: %v %v", st, err)
	}
}
