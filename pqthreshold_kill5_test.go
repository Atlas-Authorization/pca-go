package pca

import "testing"

func TestP2xHybridSignRefusesAQuorumBelowTheThreshold(t *testing.T) {
	signer, err := NewMlDsa65Signer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	out, err := HybridThresholdSign(map[string]any{}, HybridFrost{GroupPublicKey: b64.EncodeToString(make([]byte, 32)),
		Quorum: []FrostParticipantShare{{Identifier: 1}}, T: 2}, []PqSigner{signer}, nil)
	if err == nil || out != nil || err.Error() != "hybridThresholdSign: FROST quorum of 1 is below the threshold t=2" {
		t.Fatalf("%v %v", out, err)
	}
}
