package pca

import "testing"

func TestM6xJWKThumbprintNonObjectReturnsEmpty(t *testing.T) {
	if s, err := JWKThumbprint(5.0, ""); s != "" || err == nil || err.Error() != "JWK must be an object" {
		t.Fatalf("got %q %v", s, err)
	}
}

// A "b64" critical header names the b64 parameter, which must then be present.
func TestM6xJWTVerifyCritB64NeedsTheParameter(t *testing.T) {
	o := JWTVerifyOptions{Algorithms: []string{"EdDSA"}}
	if m := joseKillMsg(t, joseKillVerify(joseKillB64(`{"alg":"EdDSA","crit":["b64"]}`)+".e30.AA", o)); m != "Extension Header Parameter missing" {
		t.Fatalf("crit b64 without a b64 member: %q", m)
	}
}
