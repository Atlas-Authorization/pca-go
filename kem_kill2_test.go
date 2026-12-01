package pca

import (
	"strings"
	"testing"
)

func TestN4yKemLevelRefusesBadKeys(t *testing.T) {
	for name, lv := range map[string]*kemLevel{"768": kemLevel768, "1024": kemLevel1024} {
		if ct, ss, err := lv.encaps(fill(lv.ekLen, 0xff), fill(32, 1)); err == nil || ct != nil || ss != nil {
			t.Errorf("%s encaps with an unreduced key: %v", name, err)
		}
		// the right length but a wrong embedded H(ek)
		if ss, err := lv.decaps(fill(lv.dkLen, 1), fill(lv.ctLen, 2)); err == nil || ss != nil {
			t.Errorf("%s decaps with a garbage key: %v", name, err)
		}
		if ss, err := lv.decaps(fill(lv.dkLen-1, 1), fill(lv.ctLen, 2)); err == nil || ss != nil {
			t.Errorf("%s decaps with a short key: %v", name, err)
		}
	}
}

func TestN4yKemX25519SharedRefusals(t *testing.T) {
	secret := fill(32, 1)
	if ss, err := kemX25519Shared(secret, fill(31, 2)); err == nil || ss != nil {
		t.Errorf("a 31-byte peer: %v", err)
	}
	if ss, err := kemX25519Shared(secret, make([]byte, 32)); err == nil || ss != nil {
		t.Errorf("a low-order peer: %v", err)
	}
}

func TestN4yKemEncapsulateRefusals(t *testing.T) {
	x, err := kemX25519Pub(fill(32, 5))
	if err != nil {
		t.Fatal(err)
	}
	pk := kemCat(x, make([]byte, kemLevel768.ekLen))
	if _, err := kemEncapsulate(kemLevel768, len(pk), kemDomain768, "who", pk, fill(63, 6)); err == nil || err.Error() != "who: need 64 random bytes" {
		t.Fatalf("short rng: %v", err)
	}
	// a low-order recipient key is refused before the ML-KEM part is looked at
	bad := kemCat(make([]byte, 32), fill(kemLevel768.ekLen, 0xff))
	_, err = kemEncapsulate(kemLevel768, len(bad), kemDomain768, "who", bad, fill(64, 6))
	if err == nil || strings.Contains(err.Error(), "modulus") {
		t.Fatalf("low-order recipient: %v", err)
	}
}

func TestN4yKemDecapsulateErrorsSurface(t *testing.T) {
	eph, err := kemX25519Pub(fill(32, 2))
	if err != nil {
		t.Fatal(err)
	}
	sk := kemCat(fill(32, 1), fill(kemLevel768.dkLen, 1))
	// a low-order ephemeral key
	ct := make([]byte, HybridCiphertextLen)
	if ss, err := kemDecapsulate(kemLevel768, HybridCiphertextLen, kemDomain768, "w", ct, sk); err == nil || ss != nil {
		t.Errorf("low-order ephemeral: %v", err)
	}
	// a well-formed ephemeral key but an ML-KEM secret key whose embedded H(ek) is wrong
	ct = kemCat(eph, make([]byte, HybridCiphertextLen-32))
	if ss, err := kemDecapsulate(kemLevel768, HybridCiphertextLen, kemDomain768, "w", ct, sk); err == nil || ss != nil {
		t.Errorf("garbage ML-KEM key: %v", err)
	}
}

func TestN4yKemXWingRefusals(t *testing.T) {
	if kp, err := XWingKeygenFromSeed(fill(31, 1)); err == nil || kp.PublicKey != nil || kp.SecretKey != nil {
		t.Errorf("short seed: %v", err)
	}
	if ss, err := XWingDecapsulate(make([]byte, XWingCiphertextLen), fill(31, 1)); err == nil || ss != nil {
		t.Errorf("short secret key: %v", err)
	}
	// an all-zero ML-KEM part passes the modulus check; the all-zero X25519 part is a low-order point
	if enc, err := XWingEncapsulateDerand(make([]byte, XWingPublicKeyLen), fill(XWingESeedLen, 3)); err == nil || enc.Ciphertext != nil {
		t.Errorf("low-order X25519 key: %v", err)
	}
}

func TestN4yKemKeyChecksRefuseAnUnknownLevel(t *testing.T) {
	if ok, err := MlKemEncapsulationKeyCheck(512, nil); ok || err == nil || !strings.Contains(err.Error(), "unknown ML-KEM level 512") {
		t.Errorf("encapsulation: %v %v", ok, err)
	}
	if ok, err := MlKemDecapsulationKeyCheck(512, nil); ok || err == nil || !strings.Contains(err.Error(), "unknown ML-KEM level 512") {
		t.Errorf("decapsulation: %v %v", ok, err)
	}
}
