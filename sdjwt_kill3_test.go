package pca

import (
	"math"
	"strings"
	"testing"
)

func TestM4xSdjwtIssueRefusalsReturnNoToken(t *testing.T) {
	pc := l7sdPc()
	pc["cap_chain"] = []any{}
	tok, err := IssuePcaSdJwt(pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed})
	if err == nil || tok != "" || err.Error() != "pca-sdjwt: pcActn.cap_chain must be a non-empty array" {
		t.Fatalf("empty chain: %q %v", tok, err)
	}
	pc = l7sdPc()
	pc["custom"] = math.NaN()
	tok, err = IssuePcaSdJwt(pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed, Disclosable: []string{}})
	if err == nil || tok != "" || err.Error() != "pca-sdjwt: payload is not JSON-serializable" {
		t.Fatalf("unserialisable payload: %q %v", tok, err)
	}
	tok, err = IssuePcaSdJwt(l7sdPc(), SdJwtIssueOptions{IssuerSeed: l7sdSeed, SigningAlg: l7sdSP("ES256")})
	if err == nil || tok != "" || !strings.Contains(err.Error(), "does not fit an Ed25519 key") {
		t.Fatalf("alg that does not fit the key: %q %v", tok, err)
	}
	pc = l7sdPc()
	pc["cap_chain"] = []any{map[string]any{"issuer": "iss1", "holder": ""}}
	tok, err = IssuePcaSdJwt(pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed, KeyBinding: &SdJwtKeyBindingEmbed{}})
	if err == nil || tok != "" || err.Error() != "pca-sdjwt: cannot derive holder key — cap_chain leaf holder is missing" {
		t.Fatalf("no holder key to derive: %q %v", tok, err)
	}
}

// A digest with no disclosure in the token is a withheld claim, not an error.
func TestM4xSdjwtPresentSkipsADigestWithNoDisclosure(t *testing.T) {
	outer := l7sdDisclosure(t, "s1", "claim", map[string]any{"_sd": []any{sdjwtHash("absent-disclosure")}})
	tok := l7sdSigned(t, `{"_sd":["`+sdjwtHash(outer)+`"],"_sd_alg":"sha-256"}`) + outer + "~"
	out, err := PresentSdJwt(tok, []string{"claim"}, nil)
	if err != nil || !strings.Contains(out, outer) {
		t.Fatalf("%q %v", out, err)
	}
}

func TestM4xSdjwtKeyBindingAgeBoundaryIsInclusive(t *testing.T) {
	pc := l7sdPc()
	pc["iat"] = float64(1000000)
	pc["exp"] = float64(9000000000000)
	sd, err := IssuePcaSdJwt(pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed, KeyBinding: &SdJwtKeyBindingEmbed{HolderPublicKey: l7sdPub(l7sdHolderSeed)}})
	if err != nil {
		t.Fatal(err)
	}
	kbIat := 1000.0
	tok, err := PresentSdJwt(sd, []string{"cap_chain"}, &SdJwtPresentKeyBinding{HolderSeed: l7sdHolderSeed, Audience: l7sdSP("kb-aud"), Nonce: l7sdSP("n1"), Iat: &kbIat})
	if err != nil {
		t.Fatal(err)
	}
	o := SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), ExpectedAudience: []string{"issuer-aud"}, ExpectedKbAudience: []string{"kb-aud"}, NowMs: l7sdFP(1060000), KbMaxAgeSec: l7sdFP(60)}
	if r := VerifyPcaSdJwt(tok, o); !r.OK {
		t.Fatalf("a key-binding exactly at the accepted age passes: %q", r.Reason)
	}
	o.KbMaxAgeSec = l7sdFP(59)
	if r := VerifyPcaSdJwt(tok, o); r.OK || r.Reason != "KB-JWT is older than the accepted window" {
		t.Fatalf("one second older does not: %v %q", r.OK, r.Reason)
	}
}
