package pca

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestP4xToTransactionTokenTTLBoundary(t *testing.T) {
	for _, bad := range []float64{0, -1} {
		bad := bad
		a := txnKillArgs()
		a.TTLSec = &bad
		tok, err := ToTransactionToken(a)
		if err == nil || err.Error() != "toTransactionToken: ttlSec must be > 0" || tok != "" {
			t.Fatalf("ttl %v: %q %v", bad, tok, err)
		}
	}
	one := 1.0
	a := txnKillArgs()
	a.TTLSec = &one
	tok, err := ToTransactionToken(a)
	if err != nil {
		t.Fatalf("a 1 s ttl is valid: %v", err)
	}
	_, p := txnDecode(tok)
	iat, _ := p["iat"].(float64)
	exp, _ := p["exp"].(float64)
	if exp-iat != 1 {
		t.Fatalf("iat %v exp %v", p["iat"], p["exp"])
	}
}

func TestP4xDraft11EmptyTrustDomainRefused(t *testing.T) {
	a := txnKillArgs()
	a.Profile, a.Scope, a.ReqWl = "draft-11", "s", "w"
	empty := ""
	a.TrustDomain = &empty
	tok, err := ToTransactionToken(a)
	if err == nil || err.Error() != "toTransactionToken: draft-11 requires a non-empty trust domain (aud)" || tok != "" {
		t.Fatalf("got %q %v", tok, err)
	}
}

func TestP4xFromTransactionTokenMalformedAct(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(txnKillSeed).Public().(ed25519.PublicKey)
	now := 1000.0
	tctx, _ := jsonObject("verb", "v", "resource", "r", "aud", "a")
	o := TxnVerifyOptions{Profile: "legacy", NowSec: &now, ReplayUnchecked: true}
	for name, act := range map[string]any{"string": "x", "number": jsNumber(1)} {
		tok := txnKillSigned(t, "exp", jsNumber(2000), "sub", "s", "tctx", tctx, "act", act)
		if _, err := FromTransactionToken(tok, pub, o); err == nil || !strings.Contains(err.Error(), "malformed `act` claim") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
