package pca

import (
	"fmt"
	"strings"
	"testing"
)

// kem.go: the X25519 helpers refuse a secret of the wrong length.
func TestKemX25519BadSecret(t *testing.T) {
	if _, err := kemX25519Pub(fill(31, 1)); err == nil {
		t.Fatal("a 31-byte secret must be refused")
	}
	peer, err := kemX25519Pub(fill(32, 2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kemX25519Shared(fill(31, 1), peer); err == nil {
		t.Fatal("a 31-byte secret must be refused")
	}
}

// kem.go kemKeygen: exactly 96 random bytes are needed.
func TestKemKeygenNeeds96Bytes(t *testing.T) {
	for _, n := range []int{95, 97} {
		if _, err := kemKeygen(kemLevel768, fill(n, 3)); err == nil || !strings.Contains(err.Error(), "need 96 random bytes") {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
}

// kem.go kemEncapsulate / XWingEncapsulateDerand: an ML-KEM key with a coefficient >= q is refused by the modulus check.
func TestKemEncapsulateModulusCheck(t *testing.T) {
	x, err := kemX25519Pub(fill(32, 5))
	if err != nil {
		t.Fatal(err)
	}
	pk := kemCat(x, fill(kemLevel768.ekLen, 0xff))
	_, err = kemEncapsulate(kemLevel768, len(pk), kemDomain768, "who", pk, fill(64, 6))
	if err == nil || !strings.Contains(err.Error(), "FIPS 203 modulus check") {
		t.Fatalf("hybrid: %v", err)
	}
	xpk := kemCat(fill(kemLevel768.ekLen, 0xff), fill(32, 7))
	if len(xpk) != XWingPublicKeyLen {
		t.Fatalf("fixture length %d", len(xpk))
	}
	if _, err := XWingEncapsulateDerand(xpk, fill(XWingESeedLen, 8)); err == nil || !strings.Contains(err.Error(), "FIPS 203 modulus check") {
		t.Fatalf("xwing: %v", err)
	}
}

// kem.go kemDecapsulate: a 32-byte (or shorter) secret key is malformed; any other wrong length names the expected size.
func TestKemDecapsulateKeyLengths(t *testing.T) {
	ct := make([]byte, HybridCiphertextLen)
	_, err := kemDecapsulate(kemLevel768, HybridCiphertextLen, kemDomain768, "w", ct, fill(32, 1))
	if err == nil || !strings.Contains(err.Error(), "w: malformed secret key") {
		t.Fatalf("32 bytes: %v", err)
	}
	_, err = kemDecapsulate(kemLevel768, HybridCiphertextLen, kemDomain768, "w", ct, fill(40, 1))
	want := fmt.Sprintf("w: secret key must be %d bytes (got 40)", 32+kemLevel768.dkLen)
	if err == nil || err.Error() != want {
		t.Fatalf("40 bytes: %v want %q", err, want)
	}
}
