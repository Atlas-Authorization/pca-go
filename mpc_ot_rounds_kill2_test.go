package pca

import (
	"errors"
	"math/big"
	"testing"
)

func TestK2xKemSendNilRngAndUnevenMessages(t *testing.T) {
	r := MpcOtRandomFromSeed(big.NewInt(77))
	rm, _, err := MpcKemBaseOtReceive([]int{0, 1}, r)
	if err != nil {
		t.Fatal(err)
	}
	sm, err := MpcKemBaseOtSend(roundsMsgs(2), rm, nil)
	if err != nil || len(sm.Ciphertexts) != 2 || len(sm.Encrypted) != 2 {
		t.Fatalf("send with a nil rng: %v", err)
	}
	uneven := roundsMsgs(2)
	uneven[0] = MpcOtPair{[]byte{1}, []byte{1, 2}}
	if _, err := MpcKemBaseOtSend(uneven, rm, r); err == nil || err.Error() != "kemBaseOtSend (index 0): the two messages must be equal length" {
		t.Fatalf("uneven: %v", err)
	}
}

func TestK2xKemMalSendNilRngAndUnevenMessages(t *testing.T) {
	commit, _, nonce, opening := otKillFlow(t)
	sm, err := MpcKemBaseOtMalSend(roundsMsgs(3), commit, nonce, opening, nil)
	if err != nil || len(sm.Ciphertexts) != 3 {
		t.Fatalf("mal send with a nil rng: %v", err)
	}
	uneven := roundsMsgs(3)
	uneven[0] = MpcOtPair{[]byte{1}, []byte{1, 2}}
	if _, err := MpcKemBaseOtMalSend(uneven, commit, nonce, opening, MpcOtRandomFromSeed(big.NewInt(3))); err == nil || err.Error() != "kemBaseOtMalSend (index 0): the two messages must be equal length" {
		t.Fatalf("uneven: %v", err)
	}
}

func TestK2xKemMalRandomSendAbortsOnABadOpening(t *testing.T) {
	commit, _, nonce, opening := otKillFlow(t)
	commit.Commitments[1][0] ^= 1
	var abort *MpcKemBaseOtAbort
	if rsm, err := MpcKemBaseOtMalRandomSend(commit, nonce, opening, MpcOtRandomFromSeed(big.NewInt(1))); rsm != nil || !errors.As(err, &abort) {
		t.Fatalf("random send must abort on a bad opening: %v", err)
	}
}

// Each of the four lengths is checked against the choice count on its own.
func TestK2xHybridRecoverChecksEachLength(t *testing.T) {
	two := func() []MpcOtPair { return make([]MpcOtPair, 2) }
	rec := func() [][]byte { return make([][]byte, 2) }
	three := make([]MpcOtPair, 3)
	rec3 := make([][]byte, 3)
	cases := map[string]struct {
		s      *MpcHybridSenderMessage
		ec, kr [][]byte
	}{
		"encrypted":   {&MpcHybridSenderMessage{Encrypted: three, Commitments: two()}, rec(), rec()},
		"commitments": {&MpcHybridSenderMessage{Encrypted: two(), Commitments: three}, rec(), rec()},
		"ec":          {&MpcHybridSenderMessage{Encrypted: two(), Commitments: two()}, rec3, rec()},
		"kem":         {&MpcHybridSenderMessage{Encrypted: two(), Commitments: two()}, rec(), rec3},
	}
	for name, c := range cases {
		out, err := MpcHybridReceiverRecover([]byte("sid"), []int{0, 1}, c.s, c.ec, c.kr)
		if out != nil || err == nil || err.Error() != "hybridReceiverRecover: length mismatch" {
			t.Errorf("%s: %v %v", name, out, err)
		}
	}
}
