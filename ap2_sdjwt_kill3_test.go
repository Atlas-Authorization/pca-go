package pca

import "testing"

// A 65-byte signature r || 0x00 || s decodes to the same integers a 64-byte one does, but the length is wrong.
func TestK5xAp2Es256VerifyRefusesALongSignature(t *testing.T) {
	kp, err := GenerateAp2KeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ap2Es256Sign(kp.priv, "h.p")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Ap2B64uDecode(sig, "sig")
	if err != nil || len(raw) != 64 {
		t.Fatalf("precondition: %v %d", err, len(raw))
	}
	if !ap2Es256Verify(kp.PublicJwk, "h.p", raw) {
		t.Fatal("control")
	}
	long := append(append(append([]byte{}, raw[:32]...), 0), raw[32:]...)
	if ap2Es256Verify(kp.PublicJwk, "h.p", long) {
		t.Error("a 65-byte signature is refused")
	}
}

func TestK5xAp2AssertP256JwkNonObjectMessage(t *testing.T) {
	if _, err := Ap2AssertP256Jwk("nope", "agentJwk"); err == nil || err.Error() != "agentJwk: JWK must be an object" {
		t.Fatalf("got %v", err)
	}
}

// A property disclosure referenced from an array element position is refused, and the error is returned.
func TestK5xAp2ProcessDisclosuresArrayElementKindMismatch(t *testing.T) {
	b := Ap2NewDisclosureBuilder("", lane8SaltOf(""))
	d, err := b.Property("p", "v")
	if err != nil {
		t.Fatal(err)
	}
	out, err := Ap2ProcessDisclosures(map[string]any{"a": []any{map[string]any{"...": d}}}, b.Disclosures, "sha-256")
	if err == nil || out != nil || err.Error() != "SD-JWT: a property disclosure is referenced from a element position" {
		t.Fatalf("got %v %v", out, err)
	}
}
