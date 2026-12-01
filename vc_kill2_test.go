package pca

import (
	"crypto/ed25519"
	"math"
	"strings"
	"testing"
)

func n4yVcArgs() PassportToVCArgs {
	return PassportToVCArgs{IssuerSeed: fill(32, 7)}
}

func TestN4yVcDidKeyRefusals(t *testing.T) {
	if d, err := DidKeyFromEd25519(fill(31, 1)); err == nil || d != "" {
		t.Errorf("a short key: %q %v", d, err)
	}
	// 64 base58 characters are within the length guard (the invalid character is found by the decoder)...
	_, err := Ed25519FromDidKey("did:key:z" + strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "invalid base58btc character") {
		t.Errorf("64 chars: %v", err)
	}
	// ...65 are not
	_, err = Ed25519FromDidKey("did:key:z" + strings.Repeat("0", 65))
	if err == nil || !strings.Contains(err.Error(), "is not an Ed25519 (0xed01) key") {
		t.Errorf("65 chars: %v", err)
	}
}

func TestN4yVcJSONRefusesAnUnserializableValue(t *testing.T) {
	if s, err := vcJSON(math.NaN()); err == nil || s != "" {
		t.Errorf("got %q %v", s, err)
	}
}

func TestN4yVcPassportToVCRefusals(t *testing.T) {
	if s, err := PassportToVC(nil, n4yVcArgs()); err == nil || s != "" || err.Error() != "pca-vc: passport is required" {
		t.Errorf("nil passport: %q %v", s, err)
	}
	// a selectively disclosable field that cannot be serialized
	if s, err := PassportToVC(map[string]any{"weights_digest": math.NaN()}, n4yVcArgs()); err == nil || s != "" {
		t.Errorf("an unserializable disclosure: %q %v", s, err)
	}
	// a plain claim that cannot be serialized fails when the payload is
	if s, err := PassportToVC(map[string]any{"issued_at": math.NaN()}, n4yVcArgs()); err == nil || s != "" {
		t.Errorf("an unserializable payload: %q %v", s, err)
	}
	for _, ttl := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		a := n4yVcArgs()
		a.TTLSec = &ttl
		if s, err := PassportToVC(map[string]any{}, a); err == nil || s != "" || err.Error() != "pca-vc: ttlSec must be a finite number" {
			t.Errorf("ttl %v: %q %v", ttl, s, err)
		}
	}
}

func TestN4yVcVerifyRefusals(t *testing.T) {
	if _, err := VerifyPassportVC("~x", fill(32, 1), VerifyPassportVCOptions{}); err == nil || err.Error() != "pca-vc: empty SD-JWT" {
		t.Errorf("empty jwt: %v", err)
	}
	vc, err := PassportToVC(map[string]any{}, n4yVcArgs())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPassportVC(vc, fill(31, 1), VerifyPassportVCOptions{}); err == nil || err.Error() != "pca-vc: the issuer key must be a 32-byte Ed25519 public key" {
		t.Errorf("short issuer key: %v", err)
	}
	if out, err := VerifyPassportVC(vc, fill(32, 1), VerifyPassportVCOptions{}); err == nil || out != nil {
		t.Errorf("a wrong issuer key: %v %v", out, err)
	}
	// no iss claim, then an iss without a subject id
	if _, err := VerifyPassportVC(vc, n4yVcPub(), VerifyPassportVCOptions{}); err == nil || err.Error() != "pca-vc: expected string for iss" {
		t.Errorf("no iss: %v", err)
	}
	iss := "did:example:i"
	a := n4yVcArgs()
	a.IssuerDid = &iss
	vc, err = PassportToVC(map[string]any{}, a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPassportVC(vc, n4yVcPub(), VerifyPassportVCOptions{}); err == nil || err.Error() != "pca-vc: expected string for credentialSubject.id" {
		t.Errorf("no subject id: %v", err)
	}
}

func TestN4yVcParseComponentsRefusals(t *testing.T) {
	if c, ok := vcParseComponents(`("a" b)`); ok || c != nil {
		t.Errorf("an unquoted token: %v %v", c, ok)
	}
	if c, ok := vcParseComponents(`("a" "b")`); !ok || len(c) != 2 || c[0] != "a" || c[1] != "b" {
		t.Errorf("control: %v %v", c, ok)
	}
}

func TestN4yVcCoveredHeaderAbsentReturnsNoValue(t *testing.T) {
	if v, err := vcComponent("x-missing", "GET", "https://a.test/", map[string]string{}); err == nil || v != "" {
		t.Errorf("got %q %v", v, err)
	}
}

func n4yVcPub() []byte { return ed25519.NewKeyFromSeed(fill(32, 7)).Public().(ed25519.PublicKey) }
