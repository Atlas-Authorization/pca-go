package pca

import (
	"bytes"
	"testing"
)

func m2xFheActn(v float64) map[string]any {
	return map[string]any{
		"risk_claim": map[string]any{"inputs": map[string]any{"semanticDistance": jsNumber(v), "reversibility": jsNumber(0), "blastRadius": jsNumber(v),
			"taint": jsNumber(v), "confidence": jsNumber(0), "age": jsNumber(v)}},
		"action": map[string]any{"params_digest": "d"}, "aud": "a", "counter": jsNumber(1),
	}
}

func TestM2xFheClaimAcceptsTheLargestSafeInteger(t *testing.T) {
	secret := bytes.Repeat([]byte{9}, 32)
	policy := map[string]any{"scale": jsNumber(9007199254740991), "weights": []any{}}
	var saw []int64
	enc := func(pk string, scaled []int64) (string, error) { saw = scaled; return "ct", nil }
	if _, err := FheEncryptedRiskClaim(m2xFheActn(1), "pk", policy, secret, "ctx", enc); err != nil {
		t.Fatalf("2^53-1 is a safe integer: %v", err)
	}
	if len(saw) != 6 || saw[0] != 9007199254740991 {
		t.Fatalf("scaled: %v", saw)
	}
}

func TestM2xFheEvalRecoversAPanickingBackend(t *testing.T) {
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
	boom := func(string, map[string]any) (map[string]any, error) { panic("backend crashed") }
	r := FheEvalSignedRiskClaim(signed, exp, boom)
	if r["ok"] != false || r["reason"] != "evaluation failed: unknown error" {
		t.Fatalf("%v", r)
	}
}
