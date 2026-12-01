package pca

import (
	"crypto/ecdsa"
	"testing"
)

func TestM2xEatGenerateKeyPairES256Succeeds(t *testing.T) {
	sk, vk, err := EatGenerateKeyPair("ES256")
	if err != nil {
		t.Fatal(err)
	}
	k, ok := sk.(*ecdsa.PrivateKey)
	if !ok || vk == nil || vk.Kty != "EC" || vk.Crv != "P-256" || vk.EC == nil || !vk.EC.Equal(&k.PublicKey) {
		t.Fatalf("%T %+v", sk, vk)
	}
}
