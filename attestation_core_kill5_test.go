package pca

import (
	"strings"
	"testing"
)

func TestP7xAttestationVerifierKeepsItsOwnTrustedKeys(t *testing.T) {
	att, doc, exp, ctx := attTestSetup(t)
	keys := []string{att.PublicKey}
	v := CreateAttestationVerifier(AttestationVerifierOpts{
		TrustedAttestorKeys: keys,
		ResolveDocument:     func(map[string]any) map[string]any { return doc },
		ExpectedBinding:     func(map[string]any) *ExpectedAttestationBinding { return &exp },
		Now:                 func() int64 { return 1500 },
	})
	if r := v.Verify(ctx); !r.OK {
		t.Fatalf("precondition: %+v", r)
	}
	keys[0] = "tampered"
	if r := v.Verify(ctx); !r.OK {
		t.Fatalf("a later change to the caller's slice must not change the trust set: %+v", r)
	}
}

func TestP7xAttestationValidityWindowShape(t *testing.T) {
	att, _, exp, ctx := attTestSetup(t)
	h, g, ep := att.PublicKey, "grant-1", int64(0)
	mk := func(iat, end int64) map[string]any {
		d, err := att.Attest(AttestationClaims{ModelID: "m", WeightsDigest: "w", RuntimeMeasurement: "7", Operator: "op", Nonce: attTestNonce,
			IssuedAt: iat, ExpiresAt: end, HolderPub: &h, GrantRef: &g, Epoch: &ep})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	in := func(d map[string]any, now float64) VerifyAttestationInput {
		return VerifyAttestationInput{Document: d, Ctx: ctx, Expected: exp, NowMs: now, TrustedAttestorKeys: []string{att.PublicKey}}
	}
	if v := VerifyAttestation(in(mk(1000, 900), 950)); v.OK || !strings.Contains(v.Reason, "malformed attestation validity window") {
		t.Errorf("a window that ends before it starts: %+v", v)
	}
	if v := VerifyAttestation(in(mk(1500, 1500), 1500)); !v.OK {
		t.Errorf("a zero-length window is a valid window: %+v", v)
	}
}

func TestP7xMemoryNonceStoreOfOne(t *testing.T) {
	var now int64
	s, err := NewMemoryNonceStore(1, MemoryNonceStoreOptions{RetentionMs: 10, Now: func() int64 { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Consume("a") {
		t.Fatal("first")
	}
	if s.Consume("b") {
		t.Fatal("a store full of live nonces refuses a new one")
	}
	// "a" has aged out: it is new again, and it must not still occupy the only slot
	now = 20
	if !s.Consume("a") {
		t.Fatal("an aged-out nonce is new again in a store of one")
	}
	// the single entry ages out again: room is made for a different nonce
	now = 40
	if !s.Consume("b") {
		t.Fatal("room must be made from the aged-out entry")
	}
	if s.Consume("b") {
		t.Fatal("b is retained")
	}
}

func TestP7xNonceEntropyHexIsCountedAsHalfBytes(t *testing.T) {
	const hex31 = "0123456789abcdef0123456789abcde"
	if NonceEntropyOk(hex31, 0) {
		t.Error("31 hex characters carry 15.5 bytes, below the 16-byte floor")
	}
	if !NonceEntropyOk(hex31+"f", 0) {
		t.Error("32 hex characters carry 16 bytes")
	}
	if NonceEntropyOk(5, 0) || NonceEntropyOk(nil, 0) || NonceEntropyOk("", 0) {
		t.Error("a non-string or empty nonce has no entropy")
	}
}

func TestP7xAttestationDigestRefusesAnUnnormalizableDocument(t *testing.T) {
	if s, err := AttestationDigest(map[string]any{"a": make(chan int)}); err == nil || s != "" {
		t.Fatalf("%q %v", s, err)
	}
}

func TestP7xAnchorSignsWithAOneByteSeed(t *testing.T) {
	called := false
	o := AttestationAnchorOptions{Ledger: kill2Ledger{}, GuardianSeed: []byte{1}, SignTreeHead: func(seed []byte, head map[string]any, s *SuiteOpts) (map[string]any, error) {
		called = true
		return map[string]any{"ok": true}, nil
	}}
	a, err := AnchorAttestationEvidence(VerifiedAttestationEvidence{Binding: ExpectedAttestationBinding{Epoch: 1}}, o)
	if err != nil || !called || a.Sth == nil {
		t.Fatalf("%+v %v called=%v", a, err, called)
	}
}

func TestP7xCreateDevAttestorRefusesABadSeed(t *testing.T) {
	if a, err := CreateDevAttestor([]byte{1, 2, 3}, nil); err == nil || a != nil {
		t.Fatalf("%v %v", a, err)
	}
	if a, err := CreateDevAttestor(fill(32, 1), &SuiteOpts{Alg: "no-such-alg"}); err == nil || a != nil {
		t.Fatalf("%v %v", a, err)
	}
}
