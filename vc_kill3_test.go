package pca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
)

// A disclosure must be a three-element array: a two-element one is refused, never read past its end.
func TestN4zVcDisclosureNeedsThreeElements(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64u := base64.RawURLEncoding.EncodeToString
	vcWith := func(disclosureText string) string {
		d := b64u([]byte(disclosureText))
		header := b64u([]byte(`{"alg":"EdDSA","typ":"vc+sd-jwt"}`))
		payload := b64u([]byte(fmt.Sprintf(`{"vc":{"@context":["%s","%s"],"type":["VerifiableCredential","%s"],"credentialSubject":{"id":"did:example:s","passport_id":"p","model_id":"m","operator":"o","hardware_rooted":true,"issued_at":1,"_sd":["%s"]}},"_sd_alg":"sha-256","iss":"did:example:i","sub":"did:example:s"}`,
			VCContext, AgentPassportContext, AgentPassportVCType, vcSha(d))))
		return header + "." + payload + "." + b64u(ed25519.Sign(priv, []byte(header+"."+payload))) + "~" + d + "~"
	}
	if r, err := VerifyPassportVC(vcWith(`["s","weights_digest","dd"]`), pub, VerifyPassportVCOptions{}); err != nil || r["passport"].(map[string]any)["weights_digest"] != "dd" {
		t.Fatalf("control: %v", err)
	}
	for _, bad := range []string{`["s","weights_digest"]`, `["s","weights_digest","dd","x"]`} {
		if _, err := VerifyPassportVC(vcWith(bad), pub, VerifyPassportVCOptions{}); err == nil || err.Error() != "pca-vc: malformed disclosure" {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// A signature input with no parameter assignment at all is refused even when its signature is valid over the whole text.
func TestN4zVcVerifyRefusesInputWithoutAssignment(t *testing.T) {
	in := `("@method")`
	a := VerifyRequestArgs{Method: "GET", URL: "https://example.com/", SignatureInput: in}
	a.Signature = "sig1=:" + vcKillSign("\"@method\": GET\n\"@signature-params\": "+in) + ":"
	if VerifyRequestSignature(a, vcKillPub()) {
		t.Fatal("signature input without '=' accepted")
	}
	// control: the same signature under an assigned label verifies
	a.SignatureInput = "sig1=" + in
	if !VerifyRequestSignature(a, vcKillPub()) {
		t.Fatal("control refused")
	}
}

// A component list that does not parse is refused even when the signature is valid over the text built from it.
func TestN4zVcVerifyRefusesUnparsableComponents(t *testing.T) {
	params := `("a" b)`
	a := VerifyRequestArgs{Method: "GET", URL: "https://example.com/", SignatureInput: "sig1=" + params}
	a.Signature = "sig1=:" + vcKillSign("\"@signature-params\": "+params) + ":"
	if VerifyRequestSignature(a, vcKillPub()) {
		t.Fatal("unparsable component list accepted")
	}
}
