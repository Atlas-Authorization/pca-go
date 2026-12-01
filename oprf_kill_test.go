package pca

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"strings"
	"testing"

	ed "filippo.io/edwards25519"
)

func oprfKillKey(t *testing.T, mode string) (sk, pk []byte) {
	t.Helper()
	sk, pk, err := OprfDeriveKeyPair(bytes.Repeat([]byte{7}, 32), []byte("kill"), mode)
	if err != nil {
		t.Fatal(err)
	}
	return sk, pk
}

func TestOprfKillExpandXmdOversizeDstBoundary(t *testing.T) {
	msg := []byte("m")
	dst := bytes.Repeat([]byte{'d'}, 256)
	h := sha512.Sum512(append([]byte("H2C-OVERSIZE-DST-"), dst...))
	if !bytes.Equal(oprfExpandXmd(msg, dst), oprfExpandXmd(msg, h[:])) {
		t.Fatal("a 256-byte DST must be replaced by its hash")
	}
	d255 := bytes.Repeat([]byte{'d'}, 255)
	h255 := sha512.Sum512(append([]byte("H2C-OVERSIZE-DST-"), d255...))
	if bytes.Equal(oprfExpandXmd(msg, d255), oprfExpandXmd(msg, h255[:])) {
		t.Fatal("a 255-byte DST is used as it is")
	}
}

func TestOprfKillProofGenerationErrors(t *testing.T) {
	sk, _ := oprfKillKey(t, "voprf")
	k, err := oprfScalar(sk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oprfGenerateProof(ed.NewScalar(), rG, rG, rG, rG, "voprf", nil); err == nil || !strings.Contains(err.Error(), "expected valid scalar") {
		t.Fatalf("a zero key must be refused: %v", err)
	}
	if _, err := oprfGenerateProof(k, rG, rG, rG, rG, "voprf", []byte{1}); err == nil || !strings.Contains(err.Error(), "expected 32 bytes") {
		t.Fatalf("bad fixed randomness must be refused: %v", err)
	}
	if _, err := oprfGenerateProof(k, rG, rG, rG, rG, "voprf", make([]byte, 32)); err == nil || !strings.Contains(err.Error(), "expected valid scalar") {
		t.Fatalf("zero randomness must be refused: %v", err)
	}
}

func TestOprfKillVerifyProofRejectsNonCanonicalChallenge(t *testing.T) {
	proof := append(bytes.Repeat([]byte{0xff}, 32), make([]byte, 32)...)
	ok, err := oprfVerifyProof(rG, rG, rG, rG, proof, "voprf")
	if ok || err == nil || !strings.Contains(err.Error(), "non-canonical") {
		t.Fatalf("got %v %v", ok, err)
	}
}

func TestOprfKillBlindEvaluateBadProofRandomness(t *testing.T) {
	sk, pk := oprfKillKey(t, "voprf")
	_, blinded, err := OprfBlind([]byte("x"), "voprf", nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, proof, err := OprfBlindEvaluate(sk, blinded, "voprf", pk, []byte{1})
	if err == nil || ev != nil || proof != nil {
		t.Fatalf("bad proof randomness must fail: %v", err)
	}
}

func TestOprfKillFinalizeRefusesPoprfMode(t *testing.T) {
	sk, _ := oprfKillKey(t, "oprf")
	blind, blinded, err := OprfBlind([]byte("x"), "oprf", nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, _, err := OprfBlindEvaluate(sk, blinded, "oprf", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := OprfFinalize([]byte("x"), blind, ev, "poprf", nil, nil, nil)
	if err == nil || out != nil || !strings.Contains(err.Error(), "mode must be 'oprf' or 'voprf'") {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestOprfKillBlindPoprfIdentityTweakedKey(t *testing.T) {
	info := []byte("info")
	m, err := oprfInfoScalar(info)
	if err != nil {
		t.Fatal(err)
	}
	bm, err := oprfBaseMult(m)
	if err != nil {
		t.Fatal(err)
	}
	pk := rEncode(rSub(rZero, bm))
	b, bl, tk, err := OprfBlindPoprf([]byte("x"), info, pk, nil)
	if err == nil || !strings.Contains(err.Error(), "tweaked key is identity") || b != nil || bl != nil || tk != nil {
		t.Fatalf("got %v", err)
	}
}

func TestOprfKillEvaluatePoprfFramesInput(t *testing.T) {
	sk, _ := oprfKillKey(t, "oprf")
	_, err := OprfEvaluatePoprf(sk, make([]byte, oprfMaxFramed+1), nil)
	if err == nil || !strings.HasPrefix(err.Error(), "Evaluate(input): 65536 bytes exceeds") {
		t.Fatalf("got %v", err)
	}
}

func TestOprfKillRateTokenHexAndEvaluator(t *testing.T) {
	sk, _ := oprfKillKey(t, "oprf")
	if h, err := OprfRateTokenHex([]byte{1, 2}, "id", "w"); err == nil || h != "" {
		t.Fatalf("a bad key must fail, got %q %v", h, err)
	}
	h, err := OprfRateTokenHex(sk, "id", "w")
	tok, err2 := OprfRateToken(sk, "id", "w")
	if err != nil || err2 != nil || len(h) != 128 || h != OprfToHex(tok) {
		t.Fatalf("got %q %v %v", h, err, err2)
	}

	ev := OprfMakeRateEvaluator(sk)
	_, blinded, err := OprfBlind([]byte("x"), "poprf", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ev(blinded, "\xff"); err == nil || !strings.Contains(err.Error(), "window contains an unpaired surrogate") {
		t.Fatalf("an ill-formed window must be refused: %v", err)
	}
	if res, err := ev([]byte("short"), "w"); err == nil || res.EvaluatedElement != nil {
		t.Fatalf("a bad blinded element must be refused: %v", err)
	}
	if res, err := ev(blinded, "w"); err != nil || len(res.EvaluatedElement) != 32 || len(res.Proof) != 64 {
		t.Fatalf("got %v %v", res, err)
	}
}

func TestOprfKillIsRevokedPrivatePropagatesEvaluatorError(t *testing.T) {
	sk, _ := oprfKillKey(t, "oprf")
	set, err := OprfBuildRevocationSet(sk, []string{"a"}, "oprf")
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	got, err := OprfIsRevokedPrivate("a", func([]byte) (OprfEvaluated, error) { return OprfEvaluated{}, boom }, set)
	if got || err != boom {
		t.Fatalf("got %v %v", got, err)
	}
}
