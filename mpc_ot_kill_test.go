package pca

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"
)

func lane1OtRng(n int64) MpcOtRandom { return MpcOtRandomFromSeed(big.NewInt(n)) }

func lane1OtBadBinding() MpcBaseOtBinding {
	return MpcBaseOtBinding{SessionID: []byte("short"), SenderIndex: 0, ReceiverIndex: 1, Round: "r"}
}

func lane1OtGoodBinding() MpcBaseOtBinding {
	return MpcBaseOtBinding{SessionID: []byte("session-id-0123456789"), SenderIndex: 0, ReceiverIndex: 1, Round: "r"}
}

func TestLane1OtStreamScalarGivesUpAfterEightAttempts(t *testing.T) {
	calls := 0
	r := mpcStreamOtRandom{func() uint64 { calls++; return 0 }}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("an all-zero stream must panic")
			}
		}()
		r.Scalar()
	}()
	if calls != 32 {
		t.Fatalf("expected 8 attempts of 4 draws, got %d draws", calls)
	}
}

func TestLane1OtBindingReceiverIndexUpperBound(t *testing.T) {
	b := lane1OtGoodBinding()
	b.ReceiverIndex = 0xffffffff
	if _, err := MpcBindingBytes(b); err != nil {
		t.Fatalf("0xffffffff is a valid uint32 index: %v", err)
	}
	b.ReceiverIndex = 0x100000000
	if _, err := MpcBindingBytes(b); err == nil {
		t.Fatal("2^32 must be refused")
	}
}

func TestLane1OtTranscriptHashAndKosPropagateErrors(t *testing.T) {
	S := MpcEcMulBase(big.NewInt(3))
	if _, err := MpcBaseOtTranscriptHash(lane1OtBadBinding(), S, nil); err == nil {
		t.Fatal("a bad binding must fail the transcript hash")
	}
	neg := []*big.Int{big.NewInt(-1)}
	if _, err := MpcKosChiWords([]byte("b"), 0, neg, 8, nil); err == nil {
		t.Fatal("a negative column must fail the chi words")
	}
	if _, err := MpcKosChallenges([]byte("b"), 0, neg, 8); err == nil {
		t.Fatal("a negative column must fail the challenges")
	}
}

type lane1OtScalarThenZero struct{ n int }

func (r *lane1OtScalarThenZero) Scalar() *big.Int {
	r.n++
	if r.n == 1 {
		return big.NewInt(5)
	}
	return new(big.Int)
}
func (r *lane1OtScalarThenZero) Bytes(n int) []byte { return make([]byte, n) }

func TestLane1OtSenderSetupAndRandomOtErrors(t *testing.T) {
	if _, err := MpcMalBaseOtSenderSetup(lane1OtRng(1), lane1OtBadBinding()); err == nil {
		t.Fatal("setup must refuse a bad binding")
	}
	if _, err := MpcMalBaseOtSenderSetup(&lane1OtScalarThenZero{}, lane1OtGoodBinding()); err == nil {
		t.Fatal("setup must surface a failing proof nonce")
	}
	b := lane1OtBadBinding()
	if _, err := MpcMalBaseRandomOT([]int{0, 1}, lane1OtRng(2), nil, &b); err == nil {
		t.Fatal("random OT must surface the setup failure")
	}
}

func TestLane1OtNilRngIsTheCSPRNG(t *testing.T) {
	res, err := MpcMalBaseRandomOT([]int{0, 1}, nil, nil, nil)
	if err != nil || len(res.SenderPads) != 2 || len(res.RecvPads) != 2 {
		t.Fatalf("random OT with nil rng: %v", err)
	}
	if !bytes.Equal(res.RecvPads[0], res.SenderPads[0][0]) || !bytes.Equal(res.RecvPads[1], res.SenderPads[1][1]) {
		t.Fatal("receiver pads must equal the chosen sender pads")
	}
	m := []MpcOtPair{{bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)}}
	out, err := MpcBaseOT(m, []int{1}, nil, nil, nil)
	if err != nil || !bytes.Equal(out.Received[0], m[0][1]) {
		t.Fatalf("base OT with nil rng and binding: %v", err)
	}
}

func TestLane1OtSenderEncryptRefusesLengthMismatch(t *testing.T) {
	m := []MpcOtPair{{make([]byte, 4), make([]byte, 4)}}
	if _, _, err := MpcBaseOtSenderEncrypt(m, nil); err == nil {
		t.Fatal("messages and pads of different length must be refused")
	}
}

func lane1OtReceiver(seed int64) *MpcOtExtReceiver {
	r := NewMpcOtExtReceiver(lane1OtRng(seed), []byte("kos-binding"))
	r.MakeSeeds()
	return r
}

func TestLane1OtReceiverBeginRefusals(t *testing.T) {
	r := NewMpcOtExtReceiver(lane1OtRng(3), []byte("k"))
	if _, _, err := r.Begin([]int{0}); err == nil {
		t.Fatal("Begin before the base OT must fail")
	}
	r = lane1OtReceiver(3)
	if _, _, err := r.Begin([]int{0, 2}); err == nil {
		t.Fatal("a choice bit of 2 must be refused")
	}
}

func TestLane1OtReceiverMalformedColumnsGiveZeroKosValues(t *testing.T) {
	mExt := 1 + MpcOtKappa + MpcOtSsec
	cases := map[string]func(u []*big.Int){
		"nil":      func(u []*big.Int) { u[0] = nil },
		"negative": func(u []*big.Int) { u[0] = big.NewInt(-1) },
		"oversize": func(u []*big.Int) { u[0] = new(big.Int).Lsh(big.NewInt(1), uint(mExt)) },
	}
	for name, f := range cases {
		r := lane1OtReceiver(4)
		r.TamperU = func(u []*big.Int, round int) { f(u) }
		msg, _, err := r.Begin([]int{1})
		if err != nil || msg.X.Sign() != 0 || msg.TComb.Sign() != 0 {
			t.Fatalf("%s: err %v msg %+v", name, err, msg)
		}
	}
}

func TestLane1OtReceiverKosValuesFollowTamperedColumns(t *testing.T) {
	choices := []int{1, 0, 1}
	honest := lane1OtReceiver(9)
	m0, _, err := honest.Begin(choices)
	if err != nil {
		t.Fatal(err)
	}
	bent := lane1OtReceiver(9)
	bent.TamperU = func(u []*big.Int, round int) { u[0] = new(big.Int).Xor(u[0], big.NewInt(1)) }
	m1, _, err := bent.Begin(choices)
	if err != nil {
		t.Fatal(err)
	}
	if m0.X.Cmp(m1.X) == 0 {
		t.Fatal("the KOS weights must be derived from the columns actually sent")
	}
}

func TestLane1OtReceiverFinishRefusesShortState(t *testing.T) {
	r := lane1OtReceiver(5)
	p := &MpcExtPending{m: 1, choiceBits: []int{0}, t: nil, w: 1}
	if _, err := r.Finish(p, []uint64{1}, []uint64{1}); err == nil || !strings.Contains(err.Error(), "transposeCols") {
		t.Fatalf("expected the transpose error, got %v", err)
	}
}

func TestLane1OtSenderSetSeedsSizes(t *testing.T) {
	s := NewMpcOtExtSender(lane1OtRng(6), []byte("k"))
	seeds := make([][]byte, MpcOtKappa)
	if err := s.SetSeeds(seeds); err == nil {
		t.Fatal("seeds before the selector must be refused")
	}
	s.MakeSelector()
	if err := s.SetSeeds(seeds[:MpcOtKappa-1]); err == nil {
		t.Fatal("short seeds must be refused")
	}
	if err := s.SetSeeds(seeds); err != nil || !s.Ready {
		t.Fatalf("full seeds: %v", err)
	}
}

func lane1OtChannel(t *testing.T, seed int64) *MpcOtChannel {
	t.Helper()
	c := NewMpcOtChannel(lane1OtRng(seed), nil, nil)
	if _, err := c.Selector(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLane1OtRespondRefusals(t *testing.T) {
	c := lane1OtChannel(t, 11)
	msg, _, err := c.recv.Begin([]int{0})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.send.Respond(msg, []uint64{1}, []uint64{1, 2}); err == nil || !strings.Contains(err.Error(), "length mismatch") {
		t.Fatalf("uneven messages: %v", err)
	}
	mExt := 1 + MpcOtKappa + MpcOtSsec
	limit := new(big.Int).Lsh(big.NewInt(1), uint(mExt))
	abortMsg := func(mutate func(m *MpcExtRoundMsg), want string) {
		t.Helper()
		cc := lane1OtChannel(t, 12)
		mm, _, err := cc.recv.Begin([]int{0})
		if err != nil {
			t.Fatal(err)
		}
		mutate(mm)
		_, _, err = cc.send.Respond(mm, []uint64{1}, []uint64{2})
		var abort *MpcMalOtAbort
		if !errors.As(err, &abort) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: got %v", want, err)
		}
	}
	abortMsg(func(m *MpcExtRoundMsg) { m.U[0] = new(big.Int).Set(limit) }, "malformed u column 0")
	lim128 := new(big.Int).Lsh(big.NewInt(1), 128)
	abortMsg(func(m *MpcExtRoundMsg) { m.X = nil }, "malformed (x, t)")
	abortMsg(func(m *MpcExtRoundMsg) { m.TComb = nil }, "malformed (x, t)")
	abortMsg(func(m *MpcExtRoundMsg) { m.X = big.NewInt(-1) }, "malformed (x, t)")
	abortMsg(func(m *MpcExtRoundMsg) { m.TComb = big.NewInt(-1) }, "malformed (x, t)")
	abortMsg(func(m *MpcExtRoundMsg) { m.X = new(big.Int).Set(lim128) }, "malformed (x, t)")
	abortMsg(func(m *MpcExtRoundMsg) { m.TComb = new(big.Int).Set(lim128) }, "malformed (x, t)")
}

func TestLane1OtChannelSetupRefusesBadBinding(t *testing.T) {
	b := lane1OtBadBinding()
	c := NewMpcOtChannel(lane1OtRng(13), nil, &b)
	if _, err := c.Selector(); err == nil {
		t.Fatal("setup must refuse a bad binding")
	}
	c = NewMpcOtChannel(lane1OtRng(13), nil, &b)
	if _, err := c.Extend([]int{0}, []*big.Int{big.NewInt(1)}, []*big.Int{big.NewInt(2)}); err == nil {
		t.Fatal("extend must surface the setup failure")
	}
}

func TestLane1OtChannelLazySetupAndRecoveryFromBadLengths(t *testing.T) {
	c := NewMpcOtChannel(lane1OtRng(14), nil, nil)
	sel, err := c.Selector()
	if err != nil || sel == nil {
		t.Fatalf("selector: %v", err)
	}
	one, two := []*big.Int{big.NewInt(10)}, []*big.Int{big.NewInt(10), big.NewInt(11)}
	if _, err := c.Extend([]int{1}, two, one); err == nil {
		t.Fatal("msg0 too long must be refused")
	}
	if _, err := c.Extend([]int{1}, one, two); err == nil {
		t.Fatal("msg1 too long must be refused")
	}
	out, err := c.Extend([]int{1}, []*big.Int{big.NewInt(10)}, []*big.Int{big.NewInt(20)})
	if err != nil || len(out.Received) != 1 || out.Received[0].Int64() != 20 {
		t.Fatalf("a refused length must not desynchronise the channel: %v %+v", err, out)
	}
	fresh := NewMpcOtChannel(lane1OtRng(15), nil, nil)
	out, err = fresh.Extend([]int{0}, []*big.Int{big.NewInt(7)}, []*big.Int{big.NewInt(8)})
	if err != nil || out.Received[0].Int64() != 7 {
		t.Fatalf("extend on a fresh channel: %v", err)
	}
}
