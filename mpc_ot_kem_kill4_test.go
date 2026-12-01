package pca

import (
	"bytes"
	"errors"
	"math/big"
	"testing"
)

func p4xShortAt(n int) *k1xNthDrawShort {
	return &k1xNthDrawShort{inner: MpcOtRandomFromSeed(big.NewInt(11)), n: n}
}

func p4xAssertChosen(t *testing.T, what string, got [][]byte, msgs []MpcOtPair, choices []int) {
	t.Helper()
	if len(got) != len(choices) {
		t.Fatalf("%s: %d messages received, want %d", what, len(got), len(choices))
	}
	for i, c := range choices {
		if !bytes.Equal(got[i], msgs[i][c]) {
			t.Errorf("%s: message %d = %v, want %v", what, i, got[i], msgs[i][c])
		}
	}
}

// An encapsulation whose random message has the wrong width fails and the failure is returned with the ciphertext and secret empty.
func TestP4xKemEncapsReturnsTheMessageError(t *testing.T) {
	pub, _, err := mpcKemKeygen(MpcOtRandomFromSeed(big.NewInt(12)))
	if err != nil {
		t.Fatal(err)
	}
	if ct, ss, err := mpcKemEncaps(pub, MpcOtRandomFromSeed(big.NewInt(13))); err != nil || len(ct) == 0 || len(ss) == 0 {
		t.Fatalf("precondition: a 32-byte message encapsulates: %v", err)
	}
	if ct, ss, err := mpcKemEncaps(pub, p4xShortAt(1)); err == nil || ct != nil || ss != nil {
		t.Fatalf("a short message must be refused: %v %v %v", ct, ss, err)
	}
}

func TestP4xKemBaseOtReturnsKeygenAndEncapsFailures(t *testing.T) {
	msgs, choices := lane8KemMsgs(), []int{0, 1}
	res, err := MpcKemBaseOT(msgs, choices, MpcOtRandomFromSeed(big.NewInt(11)))
	if err != nil {
		t.Fatal(err)
	}
	p4xAssertChosen(t, "honest run", res.Received, msgs, choices)
	// call 1 is the receiver's first key; call 2*len(choices)+1 is the first encapsulation
	for _, n := range []int{1, 2, 2*len(choices) + 1} {
		if r, err := MpcKemBaseOT(msgs, choices, p4xShortAt(n)); err == nil || r != nil {
			t.Errorf("a failed draw at call %d must abort the run: %v %v", n, r, err)
		}
	}
}

func TestP4xKemMalReturnsStartFailureAndDefaultsRandom(t *testing.T) {
	msgs, choices := lane8KemMsgs(), []int{1, 0}
	res, err := MpcKemBaseOtMal(msgs, choices, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p4xAssertChosen(t, "nil rng", res.Received, msgs, choices)
	// call 1 is the receiver nonce, call 2 its first key
	if r, err := MpcKemBaseOtMal(msgs, choices, p4xShortAt(2), nil); err == nil || r != nil {
		t.Errorf("a failed key draw must abort: %v %v", r, err)
	}
	if r, err := MpcKemBaseOtMal(msgs[:1], choices, MpcOtRandomFromSeed(big.NewInt(2)), nil); err == nil || r != nil || err.Error() != "kemBaseOtMal: messages/choices length mismatch" {
		t.Errorf("length mismatch: %v %v", r, err)
	}
}

func TestP4xKemMalRandomReturnsStartFailureAndDefaultsRandom(t *testing.T) {
	choices := []int{1, 0}
	res, err := MpcKemBaseOtMalRandom(choices, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RecvSecrets) != 2 || len(res.SenderSecrets) != 2 {
		t.Fatalf("%d %d", len(res.RecvSecrets), len(res.SenderSecrets))
	}
	for i, c := range choices {
		if !bytes.Equal(res.RecvSecrets[i], res.SenderSecrets[i][c]) || bytes.Equal(res.RecvSecrets[i], res.SenderSecrets[i][1-c]) {
			t.Errorf("index %d: the receiver must hold exactly the chosen secret", i)
		}
	}
	if r, err := MpcKemBaseOtMalRandom(choices, p4xShortAt(2), nil); err == nil || r != nil {
		t.Errorf("a failed key draw must abort: %v %v", r, err)
	}
}

func TestP4xKemBaseOtWrappers(t *testing.T) {
	msgs, choices := lane8KemMsgs(), []int{1, 0}
	for name, fn := range map[string]MpcBaseOtFn{"semi-honest": MpcWithKemBaseOt(), "malicious": MpcWithKemBaseOtMal()} {
		got, err := fn(msgs, choices, MpcOtRandomFromSeed(big.NewInt(21)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		p4xAssertChosen(t, name, got, msgs, choices)
		if got, err := fn(msgs, choices, p4xShortAt(2)); err == nil || got != nil {
			t.Errorf("%s: the failure must be returned: %v %v", name, got, err)
		}
	}
}

func TestP4xHybridBaseOtDefaultsRandomAndAbortsOnTamper(t *testing.T) {
	msgs, choices := lane8KemMsgs(), []int{0, 1}
	res, err := MpcHybridBaseOT(msgs, choices, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p4xAssertChosen(t, "nil rng", res.Received, msgs, choices)
	flip := &MpcHybridBaseOtTamper{TamperEncrypted: func(e []MpcOtPair) { e[0][0] = append([]byte(nil), e[0][0]...); e[0][0][0] ^= 1 }}
	r, err := MpcHybridBaseOT(msgs, choices, MpcOtRandomFromSeed(big.NewInt(31)), flip)
	var abort *MpcHybridOtAbort
	if r != nil || !errors.As(err, &abort) {
		t.Fatalf("a tampered ciphertext must abort: %v %v", r, err)
	}
	if abort.Msg != "hybrid base OT (index 0): sender ciphertext inconsistent with its commitment; aborting" {
		t.Errorf("%q", abort.Msg)
	}
}
