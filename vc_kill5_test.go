package pca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
)

// p4xVcToken signs an agent-passport SD-JWT VC with the given @context and type arrays (JSON text) and one optional disclosure.
func p4xVcToken(t *testing.T, ctxJSON, typesJSON, disclosureText string) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64u := base64.RawURLEncoding.EncodeToString
	sd, tail := "[]", ""
	if disclosureText != "" {
		d := b64u([]byte(disclosureText))
		sd, tail = fmt.Sprintf(`["%s"]`, vcSha(d)), d+"~"
	}
	header := b64u([]byte(`{"alg":"EdDSA","typ":"vc+sd-jwt"}`))
	payload := b64u([]byte(fmt.Sprintf(`{"vc":{"@context":%s,"type":%s,"credentialSubject":{"id":"did:example:s","passport_id":"p","model_id":"m","operator":"o","hardware_rooted":true,"issued_at":1,"_sd":%s}},"_sd_alg":"sha-256","iss":"did:example:i","sub":"did:example:s"}`,
		ctxJSON, typesJSON, sd)))
	return header + "." + payload + "." + b64u(ed25519.Sign(priv, []byte(header+"."+payload))) + "~" + tail, pub
}

func TestP4xVcVerifyContextTypeAndDisclosureNameChecks(t *testing.T) {
	goodCtx := fmt.Sprintf(`["%s","%s"]`, VCContext, AgentPassportContext)
	goodTypes := fmt.Sprintf(`["VerifiableCredential","%s"]`, AgentPassportVCType)
	tok, pub := p4xVcToken(t, goodCtx, goodTypes, "")
	if _, err := VerifyPassportVC(tok, pub, VerifyPassportVCOptions{}); err != nil {
		t.Fatalf("control: %v", err)
	}
	cases := []struct{ name, ctx, types, disclosure, want string }{
		{"wrong first context", fmt.Sprintf(`["https://example.test/other","%s"]`, AgentPassportContext), goodTypes, "", "pca-vc: @context must begin with " + VCContext},
		{"agent type missing", goodCtx, `["VerifiableCredential","Other"]`, "", "pca-vc: type must include VerifiableCredential and " + AgentPassportVCType},
		{"base type missing", goodCtx, fmt.Sprintf(`["Other","%s"]`, AgentPassportVCType), "", "pca-vc: type must include VerifiableCredential and " + AgentPassportVCType},
		{"non-string disclosure name", goodCtx, goodTypes, `["s",5,"dd"]`, "pca-vc: expected string for disclosure name"},
	}
	for _, c := range cases {
		tok, pub := p4xVcToken(t, c.ctx, c.types, c.disclosure)
		if _, err := VerifyPassportVC(tok, pub, VerifyPassportVCOptions{}); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v want %q", c.name, err, c.want)
		}
	}
}

func TestP4xVcSignatureBaseReturnsNoTextOnError(t *testing.T) {
	base, err := vcSignatureBase([]string{"@method", "x-missing"}, "(p)", "GET", "https://example.com/", map[string]string{})
	if err == nil || base != "" {
		t.Errorf("got %q %v", base, err)
	}
}

func TestP4xVcVerifyAcceptsASignatureValueStartingWithEquals(t *testing.T) {
	out, hs := vcKillSigned(t, nil)
	a := VerifyRequestArgs{Method: "GET", URL: "https://example.com/x", Headers: hs, SignatureInput: out["signatureInput"].(string), Signature: out["signature"].(string)}
	if !VerifyRequestSignature(a, vcKillPub()) {
		t.Fatal("control: the signature verifies")
	}
	a.Signature = a.Signature[len("sig1"):]
	if a.Signature[0] != '=' {
		t.Fatalf("precondition: %q", a.Signature)
	}
	if !VerifyRequestSignature(a, vcKillPub()) {
		t.Error("a signature value that begins with '=' refused")
	}
}

func TestP4xVcNodeBase64SkipsCharactersOutsideBothAlphabets(t *testing.T) {
	if got := string(nodeBase64Lenient("QU!JD")); got != "ABC" {
		t.Errorf("got %q", got)
	}
}
