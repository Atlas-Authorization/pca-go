package pca

import (
	"bytes"
	"errors"
	"testing"

	ed "filippo.io/edwards25519"
)

func l4PopBytes(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

// l4ManualPop builds a proof of possession the way createSignerPoP does, but without its argument checks.
func l4ManualPop(t *testing.T, id float64, share, gk []byte) map[string]any {
	t.Helper()
	x, err := frostReduce(share)
	if err != nil {
		t.Fatal(err)
	}
	pk := frostBase(x).Bytes()
	k, err := frostReduce(l4PopBytes(7, 32))
	if err != nil {
		t.Fatal(err)
	}
	rb := frostBase(k).Bytes()
	e := signerPopChallenge(gk, int64(id), pk, rb)
	s := ed.NewScalar().MultiplyAdd(e, x, k)
	return map[string]any{"identifier": jsNumber(id), "publicKey": b64.EncodeToString(pk), "R": b64.EncodeToString(rb), "s": b64.EncodeToString(s.Bytes())}
}

func TestL4PopDrawFailureIsReturned(t *testing.T) {
	boom := errors.New("boom")
	calls := 0
	draw := func() ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, boom
		}
		return l4PopBytes(9, 32), nil
	}
	pop, err := createSignerPoP(1, l4PopBytes(5, 32), l4PopBytes(3, 32), nil, draw)
	if err != boom || pop != nil {
		t.Fatalf("got %v %v", pop, err)
	}
}

func TestL4PopDrawnNonceMustReduce(t *testing.T) {
	draw := func() ([]byte, error) { return l4PopBytes(9, 65), nil }
	pop, err := createSignerPoP(1, l4PopBytes(5, 32), l4PopBytes(3, 32), nil, draw)
	if err == nil || pop != nil {
		t.Fatalf("a 65-byte draw cannot be reduced: %v %v", pop, err)
	}
}

func TestL4PopVerifierRefusesABadIdentifierOrGroupKey(t *testing.T) {
	share, gk := l4PopBytes(5, 32), l4PopBytes(3, 32)
	if !VerifySignerPoP(l4ManualPop(t, 4, share, gk), gk) {
		t.Fatal("the manual proof must verify for a valid identifier and a 32-byte group key")
	}
	if VerifySignerPoP(l4ManualPop(t, 0, share, gk), gk) {
		t.Fatal("identifier 0 is never a signer")
	}
	short := l4PopBytes(3, 31)
	if VerifySignerPoP(l4ManualPop(t, 4, share, short), short) {
		t.Fatal("a 31-byte group key is refused")
	}
}

func TestL4EquivocationGuardAcceptsTheLargestRound(t *testing.T) {
	g := NewEquivocationGuard()
	if err := g.Observe("s", frostMaxSafeInt, 1, "m"); err != nil {
		t.Fatalf("round 2^53-1 is a positive integer: %v", err)
	}
	if err := g.Observe("s", frostMaxSafeInt+1, 1, "m"); err == nil {
		t.Fatal("round 2^53 is refused")
	}
}

func TestL4DecodeCommitmentNonObject(t *testing.T) {
	if _, err := DecodeCommitment("x"); err == nil || err.Error() != "bad commitment" {
		t.Fatalf("got %v", err)
	}
}
