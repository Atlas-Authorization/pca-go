package pca

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"strings"
	"testing"

	ed "filippo.io/edwards25519"
)

type n4vChunkReader struct{ chunks [][]byte }

func (r *n4vChunkReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, io.EOF
	}
	c := r.chunks[0]
	r.chunks = r.chunks[1:]
	return copy(p, c), nil
}

// a value in the biased tail [2^256 - (2^256 mod L), 2^256) is rejected and the next draw is used
func TestMpcOtKill2SecureScalarRejectsTheBiasedTail(t *testing.T) {
	old := rand.Reader
	defer func() { rand.Reader = old }()
	five := make([]byte, 32)
	five[31] = 5
	rand.Reader = &n4vChunkReader{[][]byte{bytes.Repeat([]byte{0xff}, 32), five}}
	if got := MpcSecureOtRandom().Scalar(); got.Cmp(big.NewInt(5)) != 0 {
		t.Fatalf("scalar = %v", got)
	}
}

func n4vSetup(t *testing.T) *MpcBaseOtSenderSetup {
	t.Helper()
	setup, err := MpcMalBaseOtSenderSetup(lane1OtRng(21), lane1OtGoodBinding())
	if err != nil {
		t.Fatal(err)
	}
	return setup
}

func TestMpcOtKill2ReceiverRespondRefusals(t *testing.T) {
	setup := n4vSetup(t)
	var abort *MpcBaseOtAbort
	_, _, err := MpcMalBaseOtReceiverRespond(setup.S, setup.Proof, []int{0, 1}, lane1OtRng(22), lane1OtBadBinding())
	if err == nil || errors.As(err, &abort) || !strings.Contains(err.Error(), "sessionId") {
		t.Fatalf("a bad binding is refused before anything else: %v", err)
	}
	_, _, err = MpcMalBaseOtReceiverRespond(ed.NewIdentityPoint(), setup.Proof, []int{0, 1}, lane1OtRng(22), lane1OtGoodBinding())
	if err == nil || errors.As(err, &abort) || !strings.Contains(err.Error(), "identity element") {
		t.Fatalf("the identity point is refused as S: %v", err)
	}
}

func TestMpcOtKill2SenderDeriveRefusesABadBinding(t *testing.T) {
	setup := n4vSetup(t)
	R, _, err := MpcMalBaseOtReceiverRespond(setup.S, setup.Proof, []int{0, 1}, lane1OtRng(23), lane1OtGoodBinding())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MpcMalBaseOtSenderDerive(setup.Y, setup.T, R, setup.S, lane1OtGoodBinding()); err != nil {
		t.Fatalf("a good binding derives: %v", err)
	}
	if _, err := MpcMalBaseOtSenderDerive(setup.Y, setup.T, R, setup.S, lane1OtBadBinding()); err == nil || !strings.Contains(err.Error(), "sessionId") {
		t.Fatalf("a bad binding must be refused: %v", err)
	}
}

func TestMpcOtKill2SenderEncryptMessageShape(t *testing.T) {
	pads := []MpcOtPair{{make([]byte, 16), make([]byte, 16)}}
	for _, c := range [][2]int{{4, 8}, {8, 4}, {17, 17}, {17, 4}, {4, 17}} {
		m := []MpcOtPair{{make([]byte, c[0]), make([]byte, c[1])}}
		if _, _, err := MpcBaseOtSenderEncrypt(m, pads); err == nil {
			t.Fatalf("lengths %v must be refused", c)
		}
	}
	for _, n := range []int{0, 4, 16} {
		m := []MpcOtPair{{make([]byte, n), make([]byte, n)}}
		if _, _, err := MpcBaseOtSenderEncrypt(m, pads); err != nil {
			t.Fatalf("length %d: %v", n, err)
		}
	}
}

func TestMpcOtKill2ReceiverDecryptShapeRefusals(t *testing.T) {
	var abort *MpcBaseOtAbort
	pad := make([]byte, 32)
	com := []MpcOtPair{{make([]byte, 32), make([]byte, 32)}}
	if _, err := MpcBaseOtReceiverDecrypt([]int{0, 1}, [][]byte{pad}, nil, nil); !errors.As(err, &abort) || !strings.Contains(err.Error(), "count") {
		t.Fatalf("a count mismatch aborts: %v", err)
	}
	for name, c := range map[string]struct {
		ct  MpcOtPair
		pad []byte
	}{
		"unequal":  {MpcOtPair{make([]byte, 4), make([]byte, 8)}, pad},
		"oversize": {MpcOtPair{make([]byte, 17), make([]byte, 17)}, pad},
		"shortpad": {MpcOtPair{make([]byte, 8), make([]byte, 8)}, make([]byte, 4)},
	} {
		_, err := MpcBaseOtReceiverDecrypt([]int{0}, [][]byte{c.pad}, []MpcOtPair{c.ct}, com)
		if !errors.As(err, &abort) || !strings.Contains(err.Error(), "malformed ciphertext shape") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestMpcOtKill2MessagesAre64BitNonNegative(t *testing.T) {
	two64 := new(big.Int).Lsh(big.NewInt(1), 64)
	mx := new(big.Int).Sub(two64, big.NewInt(1))
	got, err := mpcOtMsgs64([]*big.Int{new(big.Int), big.NewInt(7), mx})
	if err != nil || len(got) != 3 || got[0] != 0 || got[1] != 7 || got[2] != ^uint64(0) {
		t.Fatalf("%v %v", got, err)
	}
	for name, v := range map[string]*big.Int{"nil": nil, "negative": big.NewInt(-1), "2^64": two64} {
		if _, err := mpcOtMsgs64([]*big.Int{v}); err == nil || !strings.Contains(err.Error(), "message 0") {
			t.Fatalf("%s must be refused: %v", name, err)
		}
	}
}

func TestMpcOtKill2ReceiverAcceptsAZeroColumn(t *testing.T) {
	r := lane1OtReceiver(4)
	r.TamperU = func(u []*big.Int, round int) { u[0] = new(big.Int) }
	msg, _, err := r.Begin([]int{1})
	if err != nil {
		t.Fatal(err)
	}
	if msg.X.Sign() == 0 && msg.TComb.Sign() == 0 {
		t.Fatal("a zero column is well formed: the KOS values must be computed")
	}
}

func TestMpcOtKill2FinishRefusals(t *testing.T) {
	c := lane1OtChannel(t, 24)
	_, pending, err := c.recv.Begin([]int{0})
	if err != nil {
		t.Fatal(err)
	}
	var abort *MpcMalOtAbort
	if _, err := c.recv.Finish(pending, []uint64{}, []uint64{1}); !errors.As(err, &abort) {
		t.Fatalf("a ciphertext count mismatch aborts: %v", err)
	}
	if _, err := c.recv.Finish(pending, []uint64{1}, []uint64{1, 2}); !errors.As(err, &abort) {
		t.Fatalf("a ciphertext count mismatch aborts: %v", err)
	}
	r := lane1OtReceiver(5)
	p := &MpcExtPending{m: 1, choiceBits: []int{0}, t: make([]uint32, MpcOtCols), w: 1, rowOffset: 1 << 53}
	if _, err := r.Finish(p, []uint64{1}, []uint64{1}); err == nil || !strings.Contains(err.Error(), "tweak offset") {
		t.Fatalf("an out-of-range row offset is refused: %v", err)
	}
}

type n4vByteRng struct {
	asked []int
	i     int
}

func (r *n4vByteRng) Scalar() *big.Int { panic("unused") }
func (r *n4vByteRng) Bytes(n int) []byte {
	r.asked = append(r.asked, n)
	out := make([]byte, n)
	for k := range out {
		out[k] = byte(r.i)
	}
	r.i++
	return out
}

func TestMpcOtKill2SelectorBitIsTheLowBitOfOneByte(t *testing.T) {
	rng := &n4vByteRng{}
	sel := NewMpcOtExtSender(rng, nil).MakeSelector()
	if len(sel) != MpcOtKappa || len(rng.asked) != MpcOtKappa {
		t.Fatalf("%d %d", len(sel), len(rng.asked))
	}
	for i := range sel {
		if rng.asked[i] != 1 || sel[i] != i&1 {
			t.Fatalf("bit %d: asked %d bytes, got %d", i, rng.asked[i], sel[i])
		}
	}
}

func TestMpcOtKill2RespondRefusesBeforeSetupAndOnMalformedColumns(t *testing.T) {
	s := NewMpcOtExtSender(lane1OtRng(31), []byte("k"))
	if _, _, err := s.Respond(&MpcExtRoundMsg{}, []uint64{1}, []uint64{1}); err == nil || !strings.Contains(err.Error(), "base OT not done") {
		t.Fatalf("%v", err)
	}
	for name, v := range map[string]*big.Int{"nil": nil, "negative": big.NewInt(-1)} {
		cc := lane1OtChannel(t, 32)
		mm, _, err := cc.recv.Begin([]int{0})
		if err != nil {
			t.Fatal(err)
		}
		mm.U[0] = v
		_, _, err = cc.send.Respond(mm, []uint64{1}, []uint64{2})
		var abort *MpcMalOtAbort
		if !errors.As(err, &abort) || !strings.Contains(err.Error(), "malformed u column 0") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestMpcOtKill2RespondRefusesAnOutOfRangeRowOffset(t *testing.T) {
	cc := lane1OtChannel(t, 33)
	mm, _, err := cc.recv.Begin([]int{0})
	if err != nil {
		t.Fatal(err)
	}
	cc.send.rowsDone = 1 << 53
	if _, _, err := cc.send.Respond(mm, []uint64{1}, []uint64{2}); err == nil || !strings.Contains(err.Error(), "tweak offset") {
		t.Fatalf("%v", err)
	}
}

func TestMpcOtKill2ChannelUsesACustomBaseOt(t *testing.T) {
	calls := 0
	fn := func(messages []MpcOtPair, choices []int, rng MpcOtRandom) ([][]byte, error) {
		calls++
		out := make([][]byte, len(choices))
		for i := range choices {
			out[i] = messages[i][choices[i]&1]
		}
		return out, nil
	}
	c := NewMpcOtChannel(lane1OtRng(41), fn, nil)
	out, err := c.Extend([]int{1, 0}, []*big.Int{big.NewInt(1), big.NewInt(2)}, []*big.Int{big.NewInt(3), big.NewInt(4)})
	if err != nil || calls != 1 || c.BaseTranscript != nil {
		t.Fatalf("%v calls %d transcript %v", err, calls, c.BaseTranscript)
	}
	if len(out.Received) != 2 || out.Received[0].Int64() != 3 || out.Received[1].Int64() != 2 {
		t.Fatalf("%+v", out)
	}
}
