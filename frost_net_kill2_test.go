package pca

import (
	"errors"
	"testing"
)

func TestN2yFrostNetRandDrawsThirtyTwoBytes(t *testing.T) {
	b, err := frostNetRand()
	if err != nil || len(b) != 32 {
		t.Fatalf("got %d bytes, %v", len(b), err)
	}
}

func TestN2yIssueAllowTokenReturnsNonceDrawError(t *testing.T) {
	old := frostNetRand
	boom := errors.New("no entropy")
	frostNetRand = func() ([]byte, error) { return nil, boom }
	defer func() { frostNetRand = old }()
	tok, err := IssueAllowToken(n2yBytes(5, 32), IssueAllowOptions{Message: []byte("m"), GroupPublicKey: n2yBytes(3, 32)})
	if err != boom || tok != nil {
		t.Fatalf("got %v, %v", tok, err)
	}
}

func TestN2yPopFixedNonceMustReduce(t *testing.T) {
	pop, err := CreateSignerPoP(1, n2yBytes(5, 32), n2yBytes(3, 32), n2yBytes(9, 65))
	if err == nil || pop != nil {
		t.Fatalf("a 65-byte nonce cannot be reduced: %v, %v", pop, err)
	}
}

func n2yBytes(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
