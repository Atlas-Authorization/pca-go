package pca

import (
	"math"
	"strings"
	"testing"
)

func TestN4ySdjwtIssueErrorsReturnNoToken(t *testing.T) {
	tok, err := IssuePcaSdJwt(nil, SdJwtIssueOptions{IssuerSeed: l7sdSeed})
	if err == nil || tok != "" {
		t.Fatalf("nil pcActn: %q %v", tok, err)
	}
	pc := l7sdPc()
	delete(pc, "aud")
	tok, err = IssuePcaSdJwt(pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed})
	if err == nil || tok != "" || err.Error() != "pca-sdjwt: pcActn.aud is required" {
		t.Fatalf("no aud: %q %v", tok, err)
	}
	pc = l7sdPc()
	pc["action"] = math.NaN()
	tok, err = IssuePcaSdJwt(pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed})
	if err == nil || tok != "" || err.Error() != `pca-sdjwt: claim "action" is not JSON-serializable` {
		t.Fatalf("NaN claim: %q %v", tok, err)
	}
}

func TestN4ySdjwtCollectDigestsIgnoresOtherListsAndStrings(t *testing.T) {
	var out []string
	sdjwtCollectDigests(map[string]any{"names": []any{"d9"}, "label": "d8", "_sd": "d7", "...": []any{"d6"}}, &out)
	if len(out) != 0 {
		t.Fatalf("got %v", out)
	}
}

func TestN4ySdjwtKeysAreSorted(t *testing.T) {
	m := map[string]any{}
	for _, k := range []string{"k7", "k3", "k9", "k0", "k5", "k1", "k8", "k2", "k6", "k4"} {
		m[k] = true
	}
	got := strings.Join(sdjwtKeys(m), ",")
	if got != "k0,k1,k2,k3,k4,k5,k6,k7,k8,k9" {
		t.Fatalf("got %s", got)
	}
}

func TestN4ySdjwtPresentKeepsAValidNestedDisclosure(t *testing.T) {
	inner := l7sdDisclosure(t, "s2", "inner", "v")
	outer := l7sdDisclosure(t, "s1", "claim", map[string]any{"_sd": []any{sdjwtHash(inner)}})
	tok := l7sdSigned(t, `{"_sd":["`+sdjwtHash(outer)+`"],"_sd_alg":"sha-256"}`) + outer + "~" + inner + "~"
	out, err := PresentSdJwt(tok, []string{"claim"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "~"+outer+"~") || !strings.Contains(out, "~"+inner+"~") {
		t.Fatalf("nested disclosure dropped: %q", out)
	}
}

func TestN4ySdjwtZeroClockToleranceIsAccepted(t *testing.T) {
	tok := l7sdSigned(t, `{"aud":"x","exp":9999999999,"iat":1000,"iss":"i","sub":"s"}`)
	r := VerifyPcaSdJwt(tok, SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), ClockToleranceSec: l7sdFP(0), NowMs: l7sdFP(5e6)})
	if !r.OK {
		t.Fatalf("got %q", r.Reason)
	}
}

func n4yKbJwt(t *testing.T) string {
	t.Helper()
	jwt, err := SignCompactEdDSA(rawJSON(`{"alg":"EdDSA","typ":"kb+jwt"}`), rawJSON(`{"iat":1000}`), l7sdHolderSeed)
	if err != nil {
		t.Fatal(err)
	}
	return jwt
}

func TestN4ySdjwtKeyBindingCnfKeyErrors(t *testing.T) {
	o := SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), NowMs: l7sdFP(5e6)}
	// a jwk without a string kty is no cnf key at all
	noKty := l7sdSigned(t, `{"cnf":{"jwk":{"crv":"Ed25519"}},"aud":"x","exp":9999999999,"iat":1000,"iss":"i","sub":"s"}`) + n4yKbJwt(t)
	if r := VerifyPcaSdJwt(noKty, o); r.OK || r.Reason != "KB-JWT presented but issuer JWT has no cnf key" {
		t.Fatalf("no kty: %v %q", r.OK, r.Reason)
	}
	// a malformed OKP key is refused at import, before the KB-JWT is looked at
	bad := l7sdSigned(t, `{"cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"AA"}},"aud":"x","exp":9999999999,"iat":1000,"iss":"i","sub":"s"}`) + n4yKbJwt(t)
	if r := VerifyPcaSdJwt(bad, o); r.OK || r.Reason != "unsupported or malformed OKP JWK" {
		t.Fatalf("bad OKP: %v %q", r.OK, r.Reason)
	}
}
