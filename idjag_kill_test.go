package pca

import (
	"bytes"
	"strings"
	"testing"
)

func idjKillErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("want error %q, got %v", want, err)
	}
}

func idjKillGrant() map[string]any {
	return map[string]any{
		"oidcClaims": map[string]any{"iss": "https://idp.example", "sub": "user-1"},
		"scopes":     []any{"read"}, "audience": "https://res.example", "iss": "https://idp.example", "sub": "user-1", "agent": "ag",
		"iat": 1.0, "exp": 2.0,
	}
}

func idjKillKey(t *testing.T, b byte) ([]byte, string) {
	t.Helper()
	seed := bytes.Repeat([]byte{b}, 32)
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return seed, kp.Public
}

func TestIdJagKillIssuerRequired(t *testing.T) {
	_, err := VerifyIdJag("a.b.c", VerifyIdJagOptions{Audience: "x"})
	idjKillErr(t, err, "verifyIdJag: opts.issuer is required")
}

func TestIdJagKillPrincipalNeedsGrant(t *testing.T) {
	p, err := IdJagToPcaPrincipal(nil, nil)
	if p != nil {
		t.Fatalf("got %v", p)
	}
	idjKillErr(t, err, "idJagToPcaPrincipal: grant is required")
}

func TestIdJagKillCapabilityErrors(t *testing.T) {
	seed, pub := idjKillKey(t, 1)
	_, otherPub := idjKillKey(t, 2)

	c, err := IdJagToCapability(nil, IdJagCapabilityOptions{})
	if c != nil {
		t.Fatalf("got %v", c)
	}
	idjKillErr(t, err, "idJagToCapability: grant is required")

	_, err = IdJagToCapability(map[string]any{}, IdJagCapabilityOptions{PrincipalSecret: seed, Holder: "h"})
	idjKillErr(t, err, "idJagToCapability: opts.principalPublic is required")

	_, err = IdJagToCapability(idjKillGrant(), IdJagCapabilityOptions{PrincipalSecret: []byte{1, 2}, PrincipalPublic: pub, Holder: "h"})
	if err == nil || !strings.HasPrefix(err.Error(), "idJagToCapability: an Ed25519 seed is 32 bytes") {
		t.Fatalf("a short seed must be refused: %v", err)
	}

	_, err = IdJagToCapability(idjKillGrant(), IdJagCapabilityOptions{PrincipalSecret: seed, PrincipalPublic: otherPub, Holder: "h"})
	idjKillErr(t, err, "idJagToCapability: opts.principalSecret is not the key of opts.principalPublic")

	g := idjKillGrant()
	g["scopes"] = "read"
	_, err = IdJagToCapability(g, IdJagCapabilityOptions{PrincipalSecret: seed, PrincipalPublic: pub, Holder: "h"})
	idjKillErr(t, err, "idJagToCapability: grant.scopes must be an array")

	_, err = IdJagToCapability(idjKillGrant(), IdJagCapabilityOptions{PrincipalSecret: seed, PrincipalPublic: pub, Holder: "h", ExtraCaveats: []any{make(chan int)}})
	if err == nil {
		t.Fatal("a caveat that is not JSON must fail the mint")
	}

	out, err := IdJagToCapability(idjKillGrant(), IdJagCapabilityOptions{PrincipalSecret: seed, PrincipalPublic: pub, Holder: "h"})
	if err != nil || out["capability"] == nil {
		t.Fatalf("valid grant: %v", err)
	}
}

func TestIdJagKillFormEncodeAlphabet(t *testing.T) {
	if got := formEncode("09AZaz*-._ ~"); got != "09AZaz*-._+%7E" {
		t.Fatalf("got %q", got)
	}
}

func TestIdJagKillFormRequestOrdering(t *testing.T) {
	// the largest uint32 is not an array index, so it keeps insertion order among the other names
	base := []formEntry{{"a", strPtr("1")}, {"4294967295", strPtr("2")}}
	if r := formRequest("u", base, nil); r.Body != "a=1&4294967295=2" {
		t.Fatalf("got %q", r.Body)
	}
	// array indexes come first, in numeric order
	idx := []formEntry{{"z", strPtr("0")}, {"10", strPtr("c")}, {"2", strPtr("b")}, {"1", strPtr("a")}}
	if r := formRequest("u", idx, nil); r.Body != "1=a&2=b&10=c&z=0" {
		t.Fatalf("got %q", r.Body)
	}
}

func TestIdJagKillScopeParamStringSlice(t *testing.T) {
	p, err := idJagScopeParam([]string{"a", "", "b"})
	if err != nil || p == nil || *p != "a b" {
		t.Fatalf("got %v %v", p, err)
	}
}

func TestIdJagKillJwtBearerBadScope(t *testing.T) {
	out, err := JwtBearerAssertion(JwtBearerAssertionOptions{TokenEndpoint: "https://t", Assertion: "a", Scope: 5})
	if out != nil || err == nil || err.Error() != "scope must be a string or a list of strings" {
		t.Fatalf("got %v %v", out, err)
	}
}
