package pca

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"
)

func l2gEd(t *testing.T) *KeyPair {
	t.Helper()
	ed, err := KeyPairFromSeedB64u(b64.EncodeToString(fill(32, 2)))
	if err != nil {
		t.Fatal(err)
	}
	return ed
}

func l2gKeys(ed *KeyPair) map[string]AllowlistIssuerKey {
	return map[string]AllowlistIssuerKey{"op": {Alg: "ed25519", EdPub: ed.Public}}
}

func l2gManifest(t *testing.T, now int64, ed *KeyPair, entries ...any) map[string]any {
	t.Helper()
	body := map[string]any{"version": int64(1), "issuedAt": now - 3_600_000, "notBefore": now - 3_600_000, "expiresAt": now + 86_400_000, "entries": entries}
	man, err := SignAllowlistManifest(body, "op", "ed25519", ed, nil)
	if err != nil {
		t.Fatal(err)
	}
	return man
}

func l2gEntry(kind, value, label string) map[string]any {
	return map[string]any{"kind": kind, "value": value, "label": label}
}

// A re-pin tombstone denies a key only when it is a maa-signing-spki tombstone for THIS issuer.
func TestL2GMaaRepinRevocationNeedsKindAndIssuer(t *testing.T) {
	der, now := l2fSelfNow(t)
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spki := l2fSpkiHex(c)
	ed := l2gEd(t)
	policy := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true, AllowTrustOnFirstUse: true}
	run := func(label string) MaaTrustResult {
		rv := l2gEntry("maa-signing-spki", spki, label)
		rv["revoked"] = true
		repin := &MaaRepin{Manifest: l2gManifest(t, now, ed, rv), Verify: VerifyAllowlistOptions{IssuerKeys: l2gKeys(ed)}}
		return l2fTrustOf(t, policy, CreateMemoryMaaKeyStateStore(), l2fFetchOf(der)).GetTrustAnchors(l2fIss, now, repin)
	}
	if r := run("https://other.attest.azure.net"); !r.Ok || len(r.RootSpkiSha256) != 1 {
		t.Errorf("a tombstone for another issuer's key list does not deny this issuer's key: %+v", r)
	}
	if r := run(l2fIss); r.Ok || r.Code != MaaNoValidKeys {
		t.Errorf("a tombstone for this issuer denies the key: %+v", r)
	}
}

// The built-in pins' leaf CN default applies only when the policy names none; a policy's own list is kept.
func TestL2GMaaBuiltinLeafCnDefault(t *testing.T) {
	now := time.Now().UnixMilli()
	ed := l2gEd(t)
	run := func(leafCn string, policyCn []string) MaaTrustResult {
		p := l2fChain(t, true, pkix.Name{CommonName: leafCn}, nil, false)
		src := &BuiltinMaaPinsSource{IssuerKeys: l2gKeys(ed), Manifest: l2gManifest(t, now, ed,
			l2gEntry("maa-signing-spki", strings.Repeat("a", 64), l2fIss),
			l2gEntry("maa-chain-root-spki", l2fSpkiHex(p.root.cert), "root"),
			l2gEntry("maa-chain-intermediate-spki", l2fSpkiHex(p.mid.cert), "mid"),
			l2gEntry("attest-corroboration", strings.Repeat("b", 64), "vantages=3;method=test"))}
		pol := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, BuiltinPinsSource: src, ChainLeafCn: policyCn}
		return l2fTrustOf(t, pol, CreateMemoryMaaKeyStateStore(), l2fFetchOf(p.x5c()...)).GetTrustAnchors(l2fIss, now, nil)
	}
	if r := run(BuiltinChainLeafCn[0], nil); !r.Ok {
		t.Fatalf("the built-in leaf CN is allowed by default: %+v", r)
	}
	if r := run("leaf", nil); r.Ok || r.Code != MaaNoValidKeys || !strings.Contains(r.Reason, "chained leaf CN not allowed") {
		t.Errorf("any other leaf CN is refused by default: %+v", r)
	}
	if r := run("leaf", []string{"leaf"}); !r.Ok {
		t.Errorf("a policy's own leaf CN list is not replaced by the default: %+v", r)
	}
}
