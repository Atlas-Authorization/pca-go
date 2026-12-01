package pca

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func p6xBinding(t *testing.T) (map[string]any, map[string]any) {
	t.Helper()
	seed := bytes.Repeat([]byte{9}, 32)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	grant := map[string]any{"id": "g1"}
	b, err := BindNetworkToken(BindNetworkTokenOptions{Provider: "visa_ic", TokenRef: "tokref_abcdef12", Grant: grant, IssuerNonce: "n0123456789abcdef", HolderSecret: seed, HolderPublic: pub})
	if err != nil {
		t.Fatal(err)
	}
	expect := map[string]any{"grant": grant, "holder": b64.EncodeToString(pub), "issuerNonce": "n0123456789abcdef", "provider": "visa_ic"}
	return b, expect
}

func TestP6xBindingMessageUndefinedMemberIsNamed(t *testing.T) {
	msg, err := NetworkTokenBindingMessage(map[string]any{})
	if err == nil || err.Error() != "canonicalize: unsupported type undefined" || msg != nil {
		t.Fatalf("%q %v", msg, err)
	}
}

func TestP6xBindRefusesAShortSeedAndAnUnsignableCore(t *testing.T) {
	base := func() BindNetworkTokenOptions {
		return BindNetworkTokenOptions{Provider: "visa", TokenRef: "tokref_abcdef12", Grant: map[string]any{"id": "g"}, IssuerNonce: "n0123456789abcdef",
			HolderSecret: bytes.Repeat([]byte{3}, 32), HolderPublic: bytes.Repeat([]byte{4}, 32)}
	}
	o := base()
	o.HolderSecret = bytes.Repeat([]byte{3}, 31)
	if out, err := BindNetworkToken(o); err == nil || out != nil || !strings.Contains(err.Error(), "holderSecret must be a 32-byte Ed25519 seed") {
		t.Fatalf("%v %v", out, err)
	}
	o = base()
	o.Provider = make(chan int)
	if out, err := BindNetworkToken(o); err == nil || out != nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("%v %v", out, err)
	}
}

func TestP6xCheckBindingRefusesUnreadableOrUngradableExpectations(t *testing.T) {
	b, expect := p6xBinding(t)
	if r := CheckNetworkTokenBinding(b, expect); r != "" {
		t.Fatalf("the base binding must verify: %q", r)
	}
	if r := CheckNetworkTokenBinding(b, nil); r != "binding_malformed" {
		t.Fatalf("a null expectation: %q", r)
	}
	noGrant := map[string]any{"holder": expect["holder"], "issuerNonce": expect["issuerNonce"], "provider": "visa_ic"}
	if r := CheckNetworkTokenBinding(b, noGrant); r != "binding_malformed" {
		t.Fatalf("an expectation without a grant has no digest: %q", r)
	}
}

func TestP6xCheckBindingIsTotalWhenTheSignatureCheckPanics(t *testing.T) {
	b, expect := p6xBinding(t)
	orig := payEd25519Verify
	defer func() { payEd25519Verify = orig }()
	payEd25519Verify = func(ed25519.PublicKey, []byte, []byte) bool { panic("boom") }
	if r := CheckNetworkTokenBinding(b, expect); r != "binding_malformed" {
		t.Fatalf("%q", r)
	}
}

func TestP6xControlsFromLimitsRefusesAnUndefinedGrantAndNoCategories(t *testing.T) {
	limits := map[string]any{"categories": []any{}, "merchants": []any{}}
	if out, err := ControlsFromLimits(limits, payU); err == nil || out != nil || !strings.Contains(err.Error(), "unsupported type undefined") {
		t.Fatalf("%v %v", out, err)
	}
	if out, err := ControlsFromLimits(map[string]any{"merchants": []any{}}, map[string]any{"id": "g"}); err == nil || out != nil {
		t.Fatalf("%v %v", out, err)
	}
}

func TestP6xReconcileSurfacesReadAndLengthErrors(t *testing.T) {
	if out, err := ReconcileNetworkSettlement(nil, map[string]any{}); err == nil || out != nil || !strings.Contains(err.Error(), "Cannot read properties of null (reading 'pcactnDigest')") {
		t.Fatalf("%v %v", out, err)
	}
	rec := map[string]any{"metadata": map[string]any{"pca_pcactn": "x"}}
	if out, err := ReconcileNetworkSettlement(map[string]any{}, rec); err == nil || out != nil || !strings.Contains(err.Error(), "reading 'length'") {
		t.Fatalf("%v %v", out, err)
	}
}

func TestP6xChargeWithNetworkTokenOfAnUndefinedGrantIsRefused(t *testing.T) {
	out, err := ChargeWithNetworkToken(map[string]any{"token_ref": "tokref_abcdef12"}, map[string]any{}, map[string]any{}, nil)
	if err == nil || out != nil || err.Error() != "canonicalize: unsupported type undefined" {
		t.Fatalf("%v %v", out, err)
	}
}

func p6xTransport(calls *[]map[string]any, reply map[string]any, err error) PartnerTransport {
	return func(path string, body map[string]any) (map[string]any, error) {
		*calls = append(*calls, body)
		return reply, err
	}
}

func TestP6xPartnerIssueScopeAndRefusals(t *testing.T) {
	var calls []map[string]any
	p := VisaIntelligentCommerceAdapter(p6xTransport(&calls, map[string]any{"token_ref": "tokref_abcdef12"}, nil))
	ref, err := p.Issue(map[string]any{"currency": "usd"}, "agent")
	if err != nil || ref != "tokref_abcdef12" {
		t.Fatalf("%q %v", ref, err)
	}
	scope := calls[0]["instructions"].(map[string]any)
	if _, has := scope["expires_at"]; has {
		t.Fatalf("no expiry in the controls means none in the scope: %v", scope)
	}
	if _, err = p.Issue(map[string]any{"expiresAt": "2030"}, "agent"); err != nil {
		t.Fatal(err)
	}
	if got := calls[1]["instructions"].(map[string]any)["expires_at"]; got != "2030" {
		t.Fatalf("%v", got)
	}
	down := VisaIntelligentCommerceAdapter(p6xTransport(&calls, nil, errors.New("down")))
	if ref, err = down.Issue(map[string]any{}, "agent"); err == nil || err.Error() != "down" || ref != "" {
		t.Fatalf("%q %v", ref, err)
	}
	bad := MastercardAgentPayAdapter(p6xTransport(&calls, map[string]any{"token_ref": "x"}, nil))
	if ref, err = bad.Issue(map[string]any{}, "agent"); err == nil || ref != "" || err.Error() != "mastercard_agent_pay: provider returned token_ref_malformed" {
		t.Fatalf("%q %v", ref, err)
	}
}

func TestP6xIssueBoundNetworkTokenGates(t *testing.T) {
	limits := map[string]any{"currency": "usd", "perAuthorizationMax": "10", "totalMax": "100", "categories": []any{}, "merchants": []any{}}
	grant := map[string]any{"id": "g1"}
	seed := bytes.Repeat([]byte{9}, 32)
	pub := bytes.Repeat([]byte{4}, 32)
	var calls []map[string]any
	ok := VisaIntelligentCommerceAdapter(p6xTransport(&calls, map[string]any{"token_ref": "tokref_abcdef12"}, nil))
	binding, controls, err := IssueBoundNetworkToken(ok, limits, grant, "agent", seed, pub, "n0123456789abcdef")
	if err != nil || binding == nil || controls == nil || len(calls) != 1 || binding["token_ref"] != "tokref_abcdef12" {
		t.Fatalf("%v %v %v %d", binding, controls, err, len(calls))
	}
	calls = nil
	binding, controls, err = IssueBoundNetworkToken(ok, limits, payU, "agent", seed, pub, "n0123456789abcdef")
	if err == nil || binding != nil || controls != nil || len(calls) != 0 {
		t.Fatalf("an undefined grant must stop before the provider is called: %v %v %v %d", binding, controls, err, len(calls))
	}
	down := VisaIntelligentCommerceAdapter(p6xTransport(&calls, nil, errors.New("down")))
	binding, controls, err = IssueBoundNetworkToken(down, limits, grant, "agent", seed, pub, "n0123456789abcdef")
	if err == nil || err.Error() != "down" || binding != nil || controls != nil {
		t.Fatalf("%v %v %v", binding, controls, err)
	}
	_, _, err = IssueBoundNetworkToken(ok, limits, grant, "agent", seed, pub, "short")
	if err == nil || !strings.Contains(err.Error(), "at least 16") {
		t.Fatalf("a short nonce must fail the bind: %v", err)
	}
}
