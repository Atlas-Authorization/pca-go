package pca

import (
	"bytes"
	"testing"
)

// A valid signed claim evaluated with no backend is refused with the named reason, never handed to a nil backend.
func TestP2xFheEvalWithoutBackend(t *testing.T) {
	secret := bytes.Repeat([]byte{9}, 32)
	_, signer, _ := fheKey(secret)
	actn := m2xFheActn(0.5)
	policy := map[string]any{"scale": jsNumber(1000), "weights": []any{}}
	enc := func(pk string, scaled []int64) (string, error) { return "ct", nil }
	signed, err := FheEncryptedRiskClaim(actn, "pk", policy, secret, "ctx", enc)
	if err != nil {
		t.Fatal(err)
	}
	binding, _ := FheBindingFromPCActn(actn)
	exp := FheClaimExpectations{TrustedSigners: []string{signer}, Context: "ctx", Binding: binding, Policy: policy, Nonces: FheMemoryNonceGuard(10)}
	r := FheEvalSignedRiskClaim(signed, exp, nil)
	if r["ok"] != false || r["reason"] != "evaluation failed: no FHE evaluation backend" {
		t.Fatalf("%v", r)
	}
}
