package pca

import "testing"

// n7yAp2PrivJwk is the private JWK of a fresh key pair, plus the pair.
func n7yAp2PrivJwk(t *testing.T) (map[string]any, *Ap2KeyPair) {
	t.Helper()
	kp, err := GenerateAp2KeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"kty": "EC", "crv": "P-256", "d": ap2B64uEnc(kp.priv.D.FillBytes(make([]byte, 32))),
		"x": kp.PublicJwk["x"], "y": kp.PublicJwk["y"]}, kp
}

// Each of d, x and y must decode to exactly 32 bytes.
func TestN7yAp2KeyPairFromPrivateJwkNeeds32ByteMembers(t *testing.T) {
	jwk, _ := n7yAp2PrivJwk(t)
	if _, err := Ap2KeyPairFromPrivateJwk(jwk); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, k := range []string{"d", "x", "y"} {
		bad := map[string]any{}
		for kk, v := range jwk {
			bad[kk] = v
		}
		bad[k] = ap2B64uEnc(make([]byte, 31))
		kp, err := Ap2KeyPairFromPrivateJwk(bad)
		if err == nil || err.Error() != "Invalid JWK EC key" || kp != nil {
			t.Errorf("%s of 31 bytes: %v %v", k, kp, err)
		}
	}
}

// A missing or undecodable thumbprint input is the reference's TypeError, not a thumbprint of "undefined".
func TestN7yAp2JwkThumbprintRefusesNullAndUndefined(t *testing.T) {
	if s, err := Ap2JwkThumbprint(nil); s != "" || err == nil || err.Error() != "Cannot read properties of null (reading 'x')" {
		t.Errorf("null: %q %v", s, err)
	}
	if s, err := Ap2JwkThumbprint(ap2U); s != "" || err == nil || err.Error() != "Cannot read properties of undefined (reading 'x')" {
		t.Errorf("undefined: %q %v", s, err)
	}
}

// Every signature carries r and s whole: signing then verifying always holds (r's low byte is not overwritten by s's padding).
func TestN7yAp2Es256SignatureRoundTrips(t *testing.T) {
	kp, err := GenerateAp2KeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 48; i++ {
		sig, err := ap2Es256Sign(kp.priv, "header.payload")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Ap2B64uDecode(sig, "sig")
		if err != nil || len(raw) != 64 {
			t.Fatalf("signature %q: %v", sig, err)
		}
		if !ap2Es256Verify(kp.PublicJwk, "header.payload", raw) {
			t.Fatalf("signature %d does not verify", i)
		}
	}
}

// A JWT whose alg is not ES256 is unverified without reading the key.
func TestN7yAp2VerifyJwtEs256NeedsEs256(t *testing.T) {
	p := &Ap2ParsedJwt{Header: map[string]any{"alg": "none"}}
	if ok, err := Ap2VerifyJwtEs256(p, "not a jwk"); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if _, err := Ap2VerifyJwtEs256(&Ap2ParsedJwt{Header: map[string]any{"alg": "ES256"}}, "not a jwk"); err == nil {
		t.Fatal("an ES256 JWT with a malformed key must be an error")
	}
}

// An unsupported digest algorithm is reported as such when processing disclosures.
func TestN7yAp2ProcessDisclosuresSurfacesDigestAlgorithmError(t *testing.T) {
	b := Ap2NewDisclosureBuilder("", lane8SaltOf(""))
	d, err := b.Property("p", "v")
	if err != nil {
		t.Fatal(err)
	}
	_, want := Ap2SdDigest("abc", "md5")
	if want == nil {
		t.Fatal("precondition: md5 is unsupported")
	}
	_, err = Ap2ProcessDisclosures(map[string]any{"_sd": []any{d}}, b.Disclosures, "md5")
	if err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v want %v", err, want)
	}
}

// Plain array elements deepen the walk by exactly one level each.
func TestN7yAp2ProcessDisclosuresPlainArrayDepth(t *testing.T) {
	if _, err := Ap2ProcessDisclosures(map[string]any{"a": lane8Nest(32)}, nil, "sha-256"); err != nil {
		t.Fatalf("32 nested arrays are within the limit: %v", err)
	}
	if _, err := Ap2ProcessDisclosures(map[string]any{"a": lane8Nest(33)}, nil, "sha-256"); err == nil || err.Error() != "SD-JWT: nesting too deep" {
		t.Fatalf("33 nested arrays are too deep: %v", err)
	}
}
