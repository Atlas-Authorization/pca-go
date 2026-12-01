package pca

import "testing"

// A panic inside verification is recovered into a fail-closed result (an Ed25519 key of the wrong length makes the standard
// library panic with a string).
func TestKill3EatAdmissionRecoversPanic(t *testing.T) {
	sk, _, err := EatGenerateKeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := EatBuild(map[string]any{"issuer": "i", "nonce": "n", "channelBinding": map[string]any{"jkt": "x"}}, sk)
	if err != nil {
		t.Fatal(err)
	}
	bad := &JOSEKey{Kty: "OKP", Crv: "Ed25519", Ed25519: make([]byte, 5)}
	r := EatAdmissionEvidence(tok, bad, map[string]any{"instanceKey": "AAAA"})
	if r["ok"] != false || r["bound"] != false || r["reason"] != "Error" {
		t.Fatalf("%v", r)
	}
}
