package pca

import (
	"crypto/ed25519"
	"math"
	"math/big"
	"testing"
)

func TestL2dJsBigIntParsesEveryRadix(t *testing.T) {
	cases := map[string]string{
		"": "0", "   ": "0", "12": "12", "123": "123", "0x10": "16", "0X1f": "31", "0o17": "15", "0O7": "7", "0b101": "5",
		"0B1": "1", "+5": "5", "-5": "-5", "007": "7",
	}
	for in, want := range cases {
		n, err := jsBigInt(in)
		if err != nil || n.String() != want {
			t.Fatalf("%q: %v %v", in, n, err)
		}
	}
	for _, in := range []string{"1-2", "1+2", "abc", "+-5", "0x", "0b2", "0xg"} {
		if n, err := jsBigInt(in); err == nil || n != nil || err.Error() != "Cannot convert "+in+" to a BigInt" {
			t.Fatalf("%q: %v %v", in, n, err)
		}
	}
}

func TestL2dJsIsIntegerRefusesNegativeInfinity(t *testing.T) {
	if jsIsInteger(math.Inf(-1)) || jsIsInteger(math.Inf(1)) || jsIsInteger(math.NaN()) || jsIsInteger(1.5) || !jsIsInteger(-3) {
		t.Fatal("integer check")
	}
}

func TestL2dCounterAndLeafErrorsReturnZero(t *testing.T) {
	for _, c := range [][2]float64{{0, 0}, {-1, 3}, {8, 3}} {
		if n, err := CounterToLeafIndex(c[0], c[1]); err == nil || n != 0 {
			t.Fatalf("%v: %d %v", c, n, err)
		}
	}
	if n, err := CounterToLeafIndex(7, 3); err != nil || n != 7 {
		t.Fatalf("got %d %v", n, err)
	}
}

func TestL2dRiskQuantizerRefusesAnUnrepresentableTotal(t *testing.T) {
	q := &RiskQuantizer{}
	if n, err := q.Next(1e305); err == nil || n != nil {
		t.Fatalf("got %v %v", n, err)
	}
}

func l2dRatchet(t *testing.T) *RatchetState {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	st, err := DeriveRatchetRoot(seed, 2)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestL2dVerifyLeafSignatureShapes(t *testing.T) {
	st := l2dRatchet(t)
	msg := []byte("m")
	sig, _, err := SignAtLeaf(st, 0, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyLeafSignature(st.RootCommitment, float64(0), msg, sig) {
		t.Fatal("the signature verifies")
	}
	if VerifyLeafSignature(st.RootCommitment, float64(0), msg, "not a map") {
		t.Fatal("a non-object signature")
	}
	if VerifyLeafSignature(st.RootCommitment, "0", msg, sig) {
		t.Fatal("a string leaf index is not a number")
	}
	for _, k := range []string{"edSig", "leafPubKey", "merklePath"} {
		cp := map[string]any{}
		for a, b := range sig {
			cp[a] = b
		}
		delete(cp, k)
		if VerifyLeafSignature(st.RootCommitment, float64(0), msg, cp) {
			t.Fatalf("missing %s", k)
		}
	}
}

func TestL2dVerifyLeafSignatureBindsTheProofIndexToTheLeaf(t *testing.T) {
	st := l2dRatchet(t)
	msg := []byte("m")
	seed := st.Covering[ratchetCoverKey(0, 0)].Seed
	for level := 0; level < st.Depth; level++ {
		if ratchetBit(level, 3, st.Depth) == 0 {
			seed = ggmLeft(seed)
		} else {
			seed = ggmRight(seed)
		}
	}
	mp, err := ratchetMerkleProof(st.LeafPubKeys, 3)
	if err != nil {
		t.Fatal(err)
	}
	claimed := big.NewInt(4)
	nul, err := LeafNullifier(st.RootCommitment, float64(4))
	if err != nil {
		t.Fatal(err)
	}
	es := ed25519.Sign(ed25519.NewKeyFromSeed(ggmHMAC(seed, ggmLeafKeyDomain)), ratchetSigMessage(claimed, msg))
	forged := map[string]any{"edSig": b64.EncodeToString(es), "leafPubKey": ggmLeafPublicKey(seed), "merklePath": mp, "nullifier": nul}
	if VerifyLeafSignature(st.RootCommitment, float64(4), msg, forged) {
		t.Fatal("a key committed at leaf 3 must not sign as leaf 4")
	}
}

func TestL2dIssueRiskCommitmentSucceedsAndIsAttested(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 9)
	}
	got, err := IssueRiskCommitment(float64(0.5), "digest-1", seed)
	if err != nil || got == nil || got.RangeProof == nil {
		t.Fatalf("got %v %v", got, err)
	}
	pub := b64.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	att := map[string]any{"actionDigest": got.Attestation["actionDigest"], "sig": got.Attestation["sig"]}
	if !VerifyRiskAttestation(got.Commitment, att, pub) {
		t.Fatal("the attestation verifies")
	}
	if !VerifyRiskRange(got.Commitment, got.RangeProof) {
		t.Fatal("the range proof verifies")
	}
}
