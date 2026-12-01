package lweotkit

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// endKillRng is a seeded stream where chosen calls (by index) return one byte too few, so a downstream length check refuses.
type endKillRng struct {
	in    *SplitMix64
	calls int
	short map[int]bool
}

func newEndKillRng(seed uint64, short ...int) *endKillRng {
	r := &endKillRng{in: NewSplitMix64(seed), short: map[int]bool{}}
	for _, s := range short {
		r.short[s] = true
	}
	return r
}

func (r *endKillRng) Bytes(n int) []byte {
	c := r.calls
	r.calls++
	if r.short[c] {
		n--
	}
	return r.in.Bytes(n)
}

func endKillRecoverMsg(f func()) (msg any) {
	defer func() { msg = recover() }()
	f()
	return nil
}

func TestEndemicKillSecureRandomAndSplitMix(t *testing.T) {
	if got := SecureRandom().Bytes(32); len(got) != 32 {
		t.Fatalf("%d", len(got))
	}
	// each 64-bit draw yields exactly 8 bytes: the ninth byte is the next draw's lowest byte
	for seed := uint64(1); seed <= 5; seed++ {
		g := NewSplitMix64(seed)
		g.next()
		second := g.next()
		got := NewSplitMix64(seed).Bytes(9)
		if got[8] != byte(second) {
			t.Errorf("seed %d: ninth byte %x, want %x", seed, got[8], byte(second))
		}
	}
}

func TestEndemicKillXorLengthMismatch(t *testing.T) {
	if msg := endKillRecoverMsg(func() { xor([]byte{1}, []byte{1, 2}) }); msg != "lweotkit: XOR length mismatch" {
		t.Fatalf("%v", msg)
	}
}

func TestEndemicKillReceiveDefaultsAndRefusals(t *testing.T) {
	m, st, err := Receive([]int{0, 1}, nil)
	if err != nil || len(m.Points) != 2 || len(m.Rn) != SymBytes {
		t.Fatalf("%v", err)
	}
	if len(st.Rhos) != 2 || !bytes.Equal(st.Rhos[0], m.Rhos[0]) || !bytes.Equal(st.Rhos[1], m.Rhos[1]) {
		t.Fatal("the receiver state must keep the rhos it sent")
	}
	// the key seed (call 1) and the slot randomness (call 2) are length-checked downstream
	if _, _, err := Receive([]int{0}, newEndKillRng(1, 1)); err == nil || !strings.Contains(err.Error(), "seed must be exactly 32 bytes") {
		t.Errorf("short key seed: %v", err)
	}
	long := &endKillLong{inner: NewSplitMix64(2)}
	if _, _, err := Receive([]int{0}, long); err == nil || !strings.Contains(err.Error(), "hash input must be at most 4096 bytes") {
		t.Errorf("oversize slot randomness: %v", err)
	}
}

// endKillLong returns an oversized third draw.
type endKillLong struct {
	inner *SplitMix64
	calls int
}

func (r *endKillLong) Bytes(n int) []byte {
	c := r.calls
	r.calls++
	if c == 2 {
		n = 5000
	}
	return r.inner.Bytes(n)
}

func endKillMsg() *ReceiverMessage {
	p := func() [2][]byte { return [2][]byte{make([]byte, TVecBytes), make([]byte, TVecBytes)} }
	return &ReceiverMessage{Rn: make([]byte, SymBytes), Points: [][2][]byte{p()}, Rhos: [][]byte{make([]byte, PKBytes-TVecBytes)}}
}

func endKillAbort(t *testing.T, name string, err error, want string) {
	t.Helper()
	if !errors.Is(err, ErrEndemicAbort) || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v", name, err)
	}
}

func TestEndemicKillValidate(t *testing.T) {
	if err := validate(endKillMsg()); err != nil {
		t.Fatal(err)
	}
	endKillAbort(t, "nil", validate(nil), "malformed session nonce")
	m := endKillMsg()
	m.Rhos = nil
	endKillAbort(t, "count", validate(m), "points/rhos length mismatch")
	m = endKillMsg()
	m.Points[0][0] = make([]byte, 5)
	endKillAbort(t, "first point", validate(m), "malformed point pair at index 0")
	m = endKillMsg()
	m.Points[0][1] = make([]byte, 5)
	endKillAbort(t, "second point", validate(m), "malformed point pair at index 0")
	m = endKillMsg()
	m.Rhos[0] = make([]byte, 5)
	endKillAbort(t, "rho", validate(m), "malformed rho at index 0")
}

func TestEndemicKillEffectiveKeyRefusals(t *testing.T) {
	sid, own, rho := make([]byte, 32), make([]byte, TVecBytes), make([]byte, 32)
	if _, err := effectiveKey(sid, 0, own, make([]byte, 5000), rho); err == nil || !strings.Contains(err.Error(), "hash input") {
		t.Errorf("oversize other: %v", err)
	}
	if _, err := effectiveKey(sid, 0, own[:5], own, rho); err == nil || !strings.Contains(err.Error(), "a must be exactly") {
		t.Errorf("short own: %v", err)
	}
}

func TestEndemicKillSendRandom(t *testing.T) {
	m, st, err := Receive([]int{0, 1}, NewSplitMix64(9))
	if err != nil {
		t.Fatal(err)
	}
	sm, err := SendRandom(m, nil, nil)
	if err != nil || len(sm.Ciphertexts) != 2 {
		t.Fatalf("default entropy: %v", err)
	}
	if _, err := SendRandom(&ReceiverMessage{Rn: []byte{1}}, nil, nil); err == nil {
		t.Error("a malformed receiver message was accepted")
	}
	// payload draws (calls 0 and 1) are length-checked by the encryption
	if _, err := SendRandom(m, newEndKillRng(3, 0), nil); err == nil {
		t.Error("short payload 0 accepted")
	}
	if _, err := SendRandom(m, newEndKillRng(3, 1), nil); err == nil {
		t.Error("short payload 1 accepted")
	}
	// the receiver recovers exactly what the sender padded
	sm, err = SendRandom(m, NewSplitMix64(4), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RecoverRandom(st, sm)
	if err != nil || !bytes.Equal(got[0], sm.SenderPads[0][0]) || !bytes.Equal(got[1], sm.SenderPads[1][1]) {
		t.Fatalf("recover: %v", err)
	}
}

func TestEndemicKillRecoverRefusals(t *testing.T) {
	st := &ReceiverState{Choices: []int{0, 1}, SecretKeys: [][]byte{make([]byte, SKBytes), make([]byte, SKBytes)}, Sid: make([]byte, 32)}
	if _, err := RecoverRandom(st, nil); err == nil || !errors.Is(err, ErrEndemicAbort) {
		t.Errorf("nil message: %v", err)
	}
	ok := func() [2][]byte { return [2][]byte{make([]byte, CTBytes), make([]byte, CTBytes)} }
	if _, err := RecoverRandom(st, &SenderMessage{Ciphertexts: [][2][]byte{ok()}}); err == nil || !strings.Contains(err.Error(), "ciphertext count") {
		t.Errorf("count: %v", err)
	}
	a, b := ok(), ok()
	a[0] = make([]byte, 5)
	b[1] = make([]byte, 5)
	for name, pair := range map[string][2][]byte{"first": a, "second": b} {
		_, err := RecoverRandom(st, &SenderMessage{Ciphertexts: [][2][]byte{pair, ok()}})
		if err == nil || !strings.Contains(err.Error(), "malformed ciphertext pair at index 0") {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := &ReceiverState{Choices: []int{0}, SecretKeys: [][]byte{make([]byte, 10)}, Sid: make([]byte, 32)}
	if _, err := RecoverRandom(bad, &SenderMessage{Ciphertexts: [][2][]byte{ok()}}); err == nil || !strings.Contains(err.Error(), "secret key must be exactly") {
		t.Errorf("short secret key: %v", err)
	}
}

func TestEndemicKillBaseOTRefusals(t *testing.T) {
	msgs := [][2][]byte{{{1, 2}, {3, 4}}}
	if _, _, err := BaseOT(msgs, nil, nil, nil, nil); err == nil || err.Error() != "endemicBaseOT: messages/choices length mismatch" {
		t.Errorf("mismatch: %v", err)
	}
	got, _, err := BaseOT(msgs, []int{1}, NewSplitMix64(5), nil, nil)
	if err != nil || !bytes.Equal(got[0], []byte{3, 4}) {
		t.Fatalf("default sender entropy: %v %v", got, err)
	}
	if _, _, err := BaseOT(msgs, []int{0}, newEndKillRng(6, 1), NewSplitMix64(7), nil); err == nil {
		t.Error("a failing receiver was accepted")
	}
	uneven := [][2][]byte{{{1, 2}, {3}}}
	if _, _, err := BaseOT(uneven, []int{0}, NewSplitMix64(5), NewSplitMix64(8), nil); err == nil || !strings.Contains(err.Error(), "(index 0): the two messages must be equal length") {
		t.Errorf("uneven: %v", err)
	}
	if _, _, err := BaseOT(msgs, []int{0}, NewSplitMix64(5), newEndKillRng(8, 0), nil); err == nil {
		t.Error("short sender payload 0 accepted")
	}
	if _, _, err := BaseOT(msgs, []int{0}, NewSplitMix64(5), newEndKillRng(8, 1), nil); err == nil {
		t.Error("short sender payload 1 accepted")
	}
}
