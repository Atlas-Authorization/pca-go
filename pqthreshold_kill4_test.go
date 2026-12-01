package pca

import (
	"crypto/ed25519"
	"testing"
)

// A valid co-signature from a key outside the trusted pool never counts, and a repeated trusted signer counts once.
func TestM4xVerifyPqQuorumCountsOnlyDistinctTrustedKeys(t *testing.T) {
	seed := func(b byte) []byte {
		s := make([]byte, 32)
		s[0] = b
		return s
	}
	s1, err := NewMlDsa65Signer(seed(1))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewMlDsa65Signer(seed(2))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("m4x message")
	pool := map[string]bool{b64.EncodeToString(s1.Public()): true}
	one := 1

	untrusted, err := SignPqQuorum(msg, []PqSigner{s2}, &one)
	if err != nil {
		t.Fatal(err)
	}
	if r := VerifyPqQuorum(untrusted, msg, pool, pqtIntNum(1)); r["ok"] != false || r["count"] != 0 {
		t.Fatalf("a valid signature from an untrusted key does not count: %v", r)
	}

	twice, err := SignPqQuorum(msg, []PqSigner{s1, s1, s2}, &one)
	if err != nil {
		t.Fatal(err)
	}
	if r := VerifyPqQuorum(twice, msg, pool, pqtIntNum(1)); r["ok"] != true || r["count"] != 1 {
		t.Fatalf("a repeated trusted signer counts once: %v", r)
	}
	if r := VerifyPqQuorum(twice, msg, pool, pqtIntNum(2)); r["ok"] != false || r["count"] != 1 {
		t.Fatalf("one distinct trusted key is not two: %v", r)
	}
}

func TestM4xHybridHookErrorsOnAnUncanonicalisablePcactn(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	sk := ed25519.NewKeyFromSeed(seed)
	d := map[string]any{"v": pqtIntNum(GroupDescriptorVersion), "suite": GroupSuite, "groupPublicKey": "not-a-key", "t": pqtIntNum(1), "n": pqtIntNum(1), "signerSetCommitment": "ssc"}
	db, err := pqtDescriptorBytes(d)
	if err != nil {
		t.Fatal(err)
	}
	auth := b64.EncodeToString(sk.Public().(ed25519.PublicKey))
	signed := map[string]any{"descriptor": d, "authority": auth, "sig": b64.EncodeToString(ed25519.Sign(sk, db))}
	opts := map[string]any{"groupKey": "not-a-key", "t": pqtIntNum(1), "trustedAuthorities": []any{auth}, "groupDescriptor": signed, "pqPublicKeys": []any{}}
	if reason := pqtCheckDescriptor(opts); reason != "" {
		t.Fatalf("fixture descriptor must verify: %s", reason)
	}
	hook, err := CreateHybridThresholdVerifier(opts)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := hook(pqtKillDeep()); err == nil || r != nil {
		t.Fatalf("a pcactn that cannot be canonicalised is an error, not a verdict: %v %v", r, err)
	}
}
