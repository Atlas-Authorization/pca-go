package pca

import (
	"math/big"
	"reflect"
	"testing"
)

func TestP1xKemBaseOtReceiveReturnsAKeygenFailure(t *testing.T) {
	rm, st, err := MpcKemBaseOtReceive([]int{0}, otKillShortRng{})
	if err == nil || rm != nil || st != nil {
		t.Fatalf("got %v %v %v", rm, st, err)
	}
}

func TestP1xKemBaseOtSendRefusesABadPublicKey(t *testing.T) {
	r := MpcOtRandomFromSeed(big.NewInt(31))
	rm, _, err := MpcKemBaseOtReceive([]int{0, 1}, r)
	if err != nil {
		t.Fatal(err)
	}
	rm.PublicKeys[1][1] = []byte{1}
	if sm, err := MpcKemBaseOtSend(roundsMsgs(2), rm, r); err == nil || sm != nil {
		t.Fatalf("a malformed public key must be refused: %v %v", sm, err)
	}
}

func TestP1xKemBaseOtOpenReturnsDecapsulationAndPadFailures(t *testing.T) {
	r := MpcOtRandomFromSeed(big.NewInt(32))
	rm, st, err := MpcKemBaseOtReceive([]int{0}, r)
	if err != nil {
		t.Fatal(err)
	}
	sm, err := MpcKemBaseOtSend(roundsMsgs(1), rm, r)
	if err != nil {
		t.Fatal(err)
	}
	badCt := &MpcKemOtSenderMessage{Ciphertexts: []MpcOtPair{{[]byte{1}, sm.Ciphertexts[0][1]}}, Encrypted: sm.Encrypted}
	if out, err := MpcKemBaseOtOpen(st, badCt); err == nil || out != nil {
		t.Fatalf("a malformed ciphertext must be refused: %v %v", out, err)
	}
	huge := &MpcKemOtSenderMessage{Ciphertexts: sm.Ciphertexts, Encrypted: []MpcOtPair{{make([]byte, 1<<20+1), sm.Encrypted[0][1]}}}
	if out, err := MpcKemBaseOtOpen(st, huge); err == nil || out != nil || err.Error() != "kemOtPad: length must be an integer in [0, 1 MiB]" {
		t.Fatalf("an oversized message must be refused: %v %v", out, err)
	}
}

func TestP1xMalSenderUsesTheSuppliedRng(t *testing.T) {
	a := MpcKemBaseOtMalSenderNonce(MpcOtRandomFromSeed(big.NewInt(5)))
	b := MpcKemBaseOtMalSenderNonce(MpcOtRandomFromSeed(big.NewInt(5)))
	if !reflect.DeepEqual(a, b) {
		t.Fatal("a seeded rng must fix the sender nonce")
	}
	commit, _, nonce, opening := otKillFlow(t)
	x, err := MpcKemBaseOtMalSend(roundsMsgs(3), commit, nonce, opening, MpcOtRandomFromSeed(big.NewInt(6)))
	if err != nil {
		t.Fatal(err)
	}
	y, err := MpcKemBaseOtMalSend(roundsMsgs(3), commit, nonce, opening, MpcOtRandomFromSeed(big.NewInt(6)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(x, y) {
		t.Fatal("a seeded rng must make the committed sender's round deterministic")
	}
}

func TestP1xMalSendChecksEachLength(t *testing.T) {
	commit, _, nonce, opening := otKillFlow(t)
	r := MpcOtRandomFromSeed(big.NewInt(7))
	const want = "kemBaseOtMalSend: messages/commitments/publicKeys length mismatch"
	if _, err := MpcKemBaseOtMalSend(roundsMsgs(2), commit, nonce, opening, r); err == nil || err.Error() != want {
		t.Fatalf("fewer messages: %v", err)
	}
	short := *commit
	short.Commitments = commit.Commitments[:2]
	if _, err := MpcKemBaseOtMalSend(roundsMsgs(3), &short, nonce, opening, r); err == nil || err.Error() != want {
		t.Fatalf("fewer commitments: %v", err)
	}
	if _, err := MpcKemBaseOtMalRandomSend(&short, nonce, opening, r); err == nil || err.Error() != "kemBaseOtMalRandomSend: commitments/publicKeys length mismatch" {
		t.Fatalf("random send, fewer commitments: %v", err)
	}
}

func TestP1xHybridEncryptChecksEachSecretList(t *testing.T) {
	one := []MpcOtPair{{[]byte{1}, []byte{2}}}
	two := []MpcOtPair{{[]byte{1}, []byte{2}}, {[]byte{3}, []byte{4}}}
	const want = "hybridSenderEncrypt: messages/ecSecrets/kemSecrets length mismatch"
	if _, err := MpcHybridSenderEncrypt([]byte("sid"), one, two, one); err == nil || err.Error() != want {
		t.Fatalf("ec secrets: %v", err)
	}
	if _, err := MpcHybridSenderEncrypt([]byte("sid"), one, one, two); err == nil || err.Error() != want {
		t.Fatalf("kem secrets: %v", err)
	}
}
