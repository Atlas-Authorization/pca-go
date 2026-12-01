package pca

import "testing"

func TestK4xAp2VerifyKbHopRefusesAPrecedingMandateWithoutCnf(t *testing.T) {
	hop := &Ap2SdJwtHop{Header: map[string]any{"typ": "kb+sd-jwt+kb"}}
	_, err := Ap2VerifyKbHop(hop, Ap2PrevHop{Mandate: map[string]any{}}, Ap2KbOptions{}, "L")
	if err == nil || err.Error() != "preceding mandate: no cnf.jwk to delegate to" {
		t.Errorf("got %v", err)
	}
}

func TestK4xAp2VerifyKbHopSurfacesAnUnsupportedPrecedingDigest(t *testing.T) {
	tok, err := Ap2SignSdJwt(map[string]any{"typ": "kb+sd-jwt+kb"}, ap2Map("sd_hash", "x"), nil, ap2KeyFor("agent"))
	if err != nil {
		t.Fatal(err)
	}
	hop, err := Ap2ParseSdJwtHop(tok)
	if err != nil {
		t.Fatal(err)
	}
	prev := Ap2PrevHop{Hop: &Ap2SdJwtHop{Jwt: "j", SdAlg: "bogus"}, Mandate: ap2Map("cnf", ap2Map("jwk", ap2PubOf("agent")))}
	_, err = Ap2VerifyKbHop(hop, prev, Ap2KbOptions{}, "L")
	if err == nil || err.Error() != "unsupported digest algorithm \"bogus\"" {
		t.Errorf("got %v", err)
	}
}

func TestK4xAp2VerifyDelegationChainRefusesARootWithoutDelegatePayload(t *testing.T) {
	tok, err := Ap2SignSdJwt(map[string]any{"typ": "dc+sd-jwt"}, ap2Map("_sd_alg", "sha-256"), nil, ap2KeyFor("issuer"))
	if err != nil {
		t.Fatal(err)
	}
	r := Ap2VerifyDelegationChain(tok, ap2k2Chain())
	if r.OK || r.Reason != "root: delegate_payload missing" {
		t.Errorf("ok=%v reason=%q", r.OK, r.Reason)
	}
}
