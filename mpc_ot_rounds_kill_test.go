package pca

import (
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
)

type otKillShortRng struct{}

func (otKillShortRng) Scalar() *big.Int   { return big.NewInt(1) }
func (otKillShortRng) Bytes(n int) []byte { return make([]byte, 1) }

// otKillFlow runs the committed flow up to the sender's round for three transfers.
func otKillFlow(t *testing.T) (*MpcKemMalCommitMessage, *MpcKemMalReceiverState, *MpcKemMalSenderNonce, *MpcKemMalOpenMessage) {
	t.Helper()
	r := MpcOtRandomFromSeed(big.NewInt(4242))
	commit, st, err := MpcKemBaseOtMalCommit([]int{0, 1, 1}, r)
	if err != nil {
		t.Fatal(err)
	}
	return commit, st, MpcKemBaseOtMalSenderNonce(r), MpcKemBaseOtMalOpen(st)
}

func TestMpcOtRoundsKillLengthMismatchBothSides(t *testing.T) {
	r := MpcOtRandomFromSeed(big.NewInt(9))
	m := roundsMsgs(3)
	rm, st, err := MpcKemBaseOtReceive([]int{0, 1, 1}, r)
	if err != nil {
		t.Fatal(err)
	}
	sm, err := MpcKemBaseOtSend(m, rm, r)
	if err != nil {
		t.Fatal(err)
	}
	extra := MpcOtPair{[]byte{1}, []byte{2}}
	longCt := &MpcKemOtSenderMessage{Ciphertexts: append(append([]MpcOtPair{}, sm.Ciphertexts...), extra), Encrypted: sm.Encrypted}
	longEnc := &MpcKemOtSenderMessage{Ciphertexts: sm.Ciphertexts, Encrypted: append(append([]MpcOtPair{}, sm.Encrypted...), extra)}
	for name, bad := range map[string]*MpcKemOtSenderMessage{"ciphertexts": longCt, "encrypted": longEnc} {
		if _, err := MpcKemBaseOtOpen(st, bad); err == nil || err.Error() != "kemBaseOtOpen: transcript/state length mismatch" {
			t.Fatalf("open, longer %s: %v", name, err)
		}
	}

	commit, mst, nonce, opening := otKillFlow(t)
	msm, err := MpcKemBaseOtMalSend(m, commit, nonce, opening, r)
	if err != nil {
		t.Fatal(err)
	}
	mLongCt := &MpcKemMalSenderMessage{Ciphertexts: append(append([]MpcOtPair{}, msm.Ciphertexts...), extra), Encrypted: msm.Encrypted}
	mLongEnc := &MpcKemMalSenderMessage{Ciphertexts: msm.Ciphertexts, Encrypted: append(append([]MpcOtPair{}, msm.Encrypted...), extra)}
	for name, bad := range map[string]*MpcKemMalSenderMessage{"ciphertexts": mLongCt, "encrypted": mLongEnc} {
		if _, err := MpcKemBaseOtMalRecover(mst, nonce, bad, nil); err == nil || err.Error() != "kemBaseOtMalRecover: transcript/state length mismatch" {
			t.Fatalf("recover, longer %s: %v", name, err)
		}
	}

	rsm, err := MpcKemBaseOtMalRandomSend(commit, nonce, opening, r)
	if err != nil {
		t.Fatal(err)
	}
	rLong := &MpcKemMalRandomSenderMessage{Ciphertexts: append(append([]MpcOtPair{}, rsm.Ciphertexts...), extra), SenderSecrets: rsm.SenderSecrets}
	if _, err := MpcKemBaseOtMalRandomRecover(mst, nonce, rLong, nil); err == nil || err.Error() != "kemBaseOtMalRandomRecover: transcript/state length mismatch" {
		t.Fatalf("random recover: %v", err)
	}
}

func TestMpcOtRoundsKillNilRngDrawsFromTheOS(t *testing.T) {
	commit, st, err := MpcKemBaseOtMalCommit([]int{1, 0}, nil)
	if err != nil || len(commit.Commitments) != 2 || len(commit.Rn) == 0 || st == nil {
		t.Fatalf("commit with a nil rng: %v", err)
	}
	if n := MpcKemBaseOtMalSenderNonce(nil); len(n.Sn) == 0 {
		t.Fatal("sender nonce with a nil rng")
	}
	nonce := MpcKemBaseOtMalSenderNonce(nil)
	rsm, err := MpcKemBaseOtMalRandomSend(commit, nonce, MpcKemBaseOtMalOpen(st), nil)
	if err != nil || len(rsm.Ciphertexts) != 2 {
		t.Fatalf("random send with a nil rng: %v", err)
	}
}

func TestMpcOtRoundsKillSuppliedRngIsUsed(t *testing.T) {
	commit, st, nonce, opening := otKillFlow(t)
	_ = st
	a, err := MpcKemBaseOtMalRandomSend(commit, nonce, opening, MpcOtRandomFromSeed(big.NewInt(5)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := MpcKemBaseOtMalRandomSend(commit, nonce, opening, MpcOtRandomFromSeed(big.NewInt(5)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("a supplied seeded rng must make the sender's round deterministic")
	}
}

func TestMpcOtRoundsKillKeygenFailureAndOpeningAborts(t *testing.T) {
	if _, _, err := MpcKemBaseOtMalCommit([]int{0}, otKillShortRng{}); err == nil {
		t.Fatal("a failing key generation must be returned")
	}
	commit, _, nonce, opening := otKillFlow(t)
	commit.Commitments[0][0] ^= 1
	var abort *MpcKemBaseOtAbort
	if _, err := MpcKemBaseOtMalSend(roundsMsgs(3), commit, nonce, opening, MpcOtRandomFromSeed(big.NewInt(1))); !errors.As(err, &abort) {
		t.Fatalf("send must abort on a bad opening: %v", err)
	}
	if _, err := MpcKemBaseOtMalRandomSend(commit, nonce, opening, MpcOtRandomFromSeed(big.NewInt(1))); !errors.As(err, &abort) {
		t.Fatalf("random send must abort on a bad opening: %v", err)
	}
}

func TestMpcOtRoundsKillHybridEncryptErrors(t *testing.T) {
	one := []MpcOtPair{{[]byte{1}, []byte{2}}}
	sec := []MpcOtPair{{[]byte{3}, []byte{4}}}
	uneven := []MpcOtPair{{[]byte{1, 2}, []byte{3}}}
	if _, err := MpcHybridSenderEncrypt([]byte("sid"), uneven, sec, sec); err == nil || err.Error() != "hybridSenderEncrypt (index 0): the two messages must be equal length" {
		t.Fatalf("uneven messages: %v", err)
	}
	huge := []MpcOtPair{{make([]byte, 1<<20+1), make([]byte, 1<<20+1)}}
	if _, err := MpcHybridSenderEncrypt([]byte("sid"), huge, sec, sec); err == nil || !strings.HasPrefix(err.Error(), "hybridTransferKey: length must be") {
		t.Fatalf("oversized message: %v", err)
	}
	if _, err := MpcHybridSenderEncrypt([]byte("sid"), one, sec, sec); err != nil {
		t.Fatal(err)
	}
}
