package pca

import "testing"

func TestN3xEatGenerateKeyPairDefaultSucceeds(t *testing.T) {
	sk, vk, err := EatGenerateKeyPair("")
	if err != nil || sk == nil || vk == nil || vk.Kty != "OKP" || vk.Crv != "Ed25519" {
		t.Fatalf("%v %v %v", sk, vk, err)
	}
	if seed, ok := sk.([]byte); !ok || len(seed) != 32 {
		t.Fatalf("seed: %T", sk)
	}
}
