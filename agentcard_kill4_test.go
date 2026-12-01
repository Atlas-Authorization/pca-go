package pca

import (
	"strings"
	"testing"
)

func TestP4xAgentcardValidateShapes(t *testing.T) {
	cases := []struct {
		want string
		mut  func(c map[string]any)
	}{
		{"$.name: required non-empty string", func(c map[string]any) { c["name"] = "" }},
		{"$.name: required non-empty string", func(c map[string]any) { c["name"] = 1.0 }},
		{"$.iconUrl: must be a string", func(c map[string]any) { c["iconUrl"] = 1.0 }},
		{"$.documentationUrl: must be a string", func(c map[string]any) { c["documentationUrl"] = true }},
		{"$.securitySchemes: must be an object", func(c map[string]any) { c["securitySchemes"] = "x" }},
		{"$.securityRequirements: must be an array", func(c map[string]any) { c["securityRequirements"] = "x" }},
		{"$.skills[0]: must be an object", func(c map[string]any) { c["skills"] = []any{"x"} }},
		{"$.skills[0].tags: required array of strings", func(c map[string]any) { delete(c["skills"].([]any)[0].(map[string]any), "tags") }},
		{"$.capabilities.extensions[0]: must be an object", func(c map[string]any) {
			c["capabilities"] = map[string]any{"extensions": []any{"x"}}
		}},
		{"$.capabilities.extensions[0].uri: must be a string", func(c map[string]any) {
			c["capabilities"] = map[string]any{"extensions": []any{map[string]any{"uri": 1.0}}}
		}},
		{"$.capabilities.extensions[0].description: must be a string", func(c map[string]any) {
			c["capabilities"] = map[string]any{"extensions": []any{map[string]any{"description": 1.0}}}
		}},
		{"$.capabilities.extensions[0].required: must be a boolean", func(c map[string]any) {
			c["capabilities"] = map[string]any{"extensions": []any{map[string]any{"required": "yes"}}}
		}},
		{"$.capabilities.extensions[0].params: must be an object", func(c map[string]any) {
			c["capabilities"] = map[string]any{"extensions": []any{map[string]any{"params": "x"}}}
		}},
	}
	for _, tc := range cases {
		c := n4uCard()
		tc.mut(c)
		if p := AgentCardValidate1(c); len(p) != 1 || p[0] != tc.want {
			t.Errorf("%s: got %v", tc.want, p)
		}
	}
	ok := n4uCard()
	ok["securitySchemes"] = map[string]any{}
	ok["securityRequirements"] = []any{}
	ok["capabilities"] = map[string]any{"extensions": []any{
		map[string]any{},
		map[string]any{"uri": "u", "description": "d", "required": true, "params": map[string]any{}},
	}}
	if p := AgentCardValidate1(ok); len(p) != 0 {
		t.Fatalf("well-formed optional members: %v", p)
	}
}

func TestP4xAgentcardImportAndResolve(t *testing.T) {
	if _, err := agentcardImportKey(map[string]any{"kty": "oct", "k": "***"}); err == nil {
		t.Fatal("an undecodable oct key was imported")
	}
	r, why := agentcardResolve(map[string]any{"jwks": map[string]any{"keys": []any{}}})
	if r == nil || r.set == nil || why != "" {
		t.Fatalf("a JWKS resolves with no reason: %v %q", r != nil, why)
	}
	r, why = agentcardResolve(map[string]any{"jwks": "x"})
	if r != nil || !strings.HasPrefix(why, "could not resolve verification key: ") {
		t.Fatalf("a malformed JWKS: %v %q", r != nil, why)
	}
}

func TestP4xAgentcardVerifyHeaderGates(t *testing.T) {
	key := agentcardKillKey()
	r, _ := agentcardResolve(map[string]any{"key": key})
	craft := func(hdr string) map[string]any {
		return map[string]any{"protected": b64.EncodeToString([]byte(hdr)), "signature": b64.EncodeToString(make([]byte, 64))}
	}
	if _, why, err := agentcardVerifyDetached([]byte("p"), craft(`{"typ":"JOSE"}`), r); err != nil || why != `JWS "alg" (Algorithm) Header Parameter missing or invalid` {
		t.Fatalf("no alg: %q %v", why, err)
	}
	if _, why, err := agentcardVerifyDetached([]byte("p"), craft(`{"alg":""}`), r); err != nil || why != `JWS "alg" (Algorithm) Header Parameter missing or invalid` {
		t.Fatalf("empty alg: %q %v", why, err)
	}
	if _, why, err := agentcardVerifyDetached([]byte("p"), craft(`{"alg":"ES256"}`), r); err != nil || why != "Invalid key for this operation" {
		t.Fatalf("alg the key does not fit: %q %v", why, err)
	}
	if _, why, err := agentcardVerifyDetached([]byte("p"), craft(`{"alg":"EdDSA"}`), r); err != nil || why != "signature verification failed" {
		t.Fatalf("a fitting alg reaches the signature check: %q %v", why, err)
	}
}

func TestP4xAgentcardVerifyPointersOnlyWhenPresent(t *testing.T) {
	key := agentcardKillKey()
	build := func(card map[string]any) map[string]any {
		payload, err := agentcardSigningBytes(card)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := agentcardSignDetached(payload, key, AgentCardDefaultAlg, nil, false, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		c := agentcardCopy(card)
		c["signatures"] = []any{sig}
		out, err := AgentCardVerify(c, map[string]any{"key": key})
		if err != nil || out["ok"] != true {
			t.Fatalf("%v %v", out, err)
		}
		return out
	}
	out := build(map[string]any{"name": "n"})
	if _, has := out["passport"]; has {
		t.Fatalf("no passport member: %v", out)
	}
	if _, has := out["pcaProof"]; has {
		t.Fatalf("no pcaProof member: %v", out)
	}
	out = build(map[string]any{"name": "n", "pcaPassport": map[string]any{"id": "p"}, "pcaProof": "https://x/proof"})
	if pm, ok := out["passport"].(map[string]any); !ok || pm["id"] != "p" {
		t.Fatalf("passport: %v", out)
	}
	if out["pcaProof"] != "https://x/proof" {
		t.Fatalf("pcaProof: %v", out)
	}
}

func TestP4xAgentcardIssueSignedInputs(t *testing.T) {
	key := agentcardKillKey()
	if out, err := AgentCardIssueSigned(nil, key, map[string]any{}); out != nil || err == nil || err.Error() != "issueSignedAgentCard: the card must be an object" {
		t.Fatalf("nil card: %v %v", out, err)
	}
	card := map[string]any{"name": "n", "pcaPassport": map[string]any{"id": "p"}}
	out, err := AgentCardIssueSigned(card, key, map[string]any{"passport": nil})
	if err != nil {
		t.Fatalf("a null passport option keeps the card's own: %v", err)
	}
	if pm, ok := out["pcaPassport"].(map[string]any); !ok || pm["id"] != "p" {
		t.Fatalf("%v", out)
	}
	if sigs, ok := out["signatures"].([]any); !ok || len(sigs) != 1 {
		t.Fatalf("%v", out)
	}
}

func TestP4xAgentFactsSubjectMustEqualDocumentID(t *testing.T) {
	key := agentcardKillKey()
	check := func(doc map[string]any, subject string) (bool, string) {
		doc["attestations"] = []any{map[string]any{
			"issuer": "i", "subject": subject, "attests": map[string]any{}, "validFrom": "2020-01-01T00:00:00Z", "signature": "x",
		}}
		out, err := AgentFactsVerify(doc, map[string]any{"key": key, "now": 1.7e12})
		if err != nil {
			t.Fatal(err)
		}
		c := out["attestations"].([]any)[0].(map[string]any)
		return c["ok"] == true, c["reason"].(string)
	}
	if ok, why := check(map[string]any{"id": "A"}, "B"); ok || why != "attestation subject 'B' does not match agent id 'A'" {
		t.Fatalf("other subject: %v %q", ok, why)
	}
	if ok, why := check(map[string]any{"id": 5.0}, ""); ok || why != "attestation subject '' does not match agent id '5'" {
		t.Fatalf("non-string id: %v %q", ok, why)
	}
	if ok, why := check(map[string]any{}, "B"); ok || why != "attestation subject 'B' does not match agent id 'undefined'" {
		t.Fatalf("no id: %v %q", ok, why)
	}
	if ok, why := check(map[string]any{"id": "A"}, "A"); ok || why != "signature did not verify: signature is malformed" {
		t.Fatalf("matching subject proceeds to the signature: %v %q", ok, why)
	}
}

func TestP4xAgentcardRegistryEntryInputs(t *testing.T) {
	if out, err := AgentCardToRegistryEntry(map[string]any{}, map[string]any{"attestations": 5.0}); out != nil || err == nil || err.Error() != "facts.attestations is not iterable" {
		t.Fatalf("a number is not iterable: %v %v", out, err)
	}
	if out, err := AgentCardToRegistryEntry(map[string]any{}, map[string]any{"attestations": map[string]any{}}); out != nil || err == nil {
		t.Fatalf("an object is not iterable: %v %v", out, err)
	}
	out, err := AgentCardToRegistryEntry(map[string]any{"url": "https://h"}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out["name"]; has {
		t.Fatalf("a card without a name yields no name member: %v", out)
	}
	out, err = AgentCardToRegistryEntry(map[string]any{"name": "n"}, map[string]any{})
	if err != nil || out["name"] != "n" {
		t.Fatalf("%v %v", out, err)
	}
}

func TestP4xAgentcardNormalizePath(t *testing.T) {
	for in, want := range map[string]string{"x/": "x", "/": "/", "/x/": "/x", "/x//": "/x/", "/x?q/": "/x", "": ""} {
		if got := agentcardNormalizePath(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestP4xAgentcardWellKnownSpecialExtraSlashes(t *testing.T) {
	p := AgentCardWellKnownPath
	if got, ok := agentcardWellKnownURL("https:///u:p@h/x", p); !ok || got != "https://u:p@h"+p {
		t.Fatalf("(%q,%v)", got, ok)
	}
}
