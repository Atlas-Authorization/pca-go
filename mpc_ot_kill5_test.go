package pca

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
	"testing"
)

func TestP7xSecureScalarKeepsValuesJustBelowTheBound(t *testing.T) {
	old := rand.Reader
	defer func() { rand.Reader = old }()
	// 2^255 is far below the rejection bound (a multiple of L just under 2^256), so it is reduced, not redrawn
	half := make([]byte, 32)
	half[0] = 0x80
	rand.Reader = &n4vChunkReader{[][]byte{half}}
	want := new(big.Int).Mod(new(big.Int).Lsh(big.NewInt(1), 255), MpcEcL)
	if got := MpcSecureOtRandom().Scalar(); got.Cmp(want) != 0 {
		t.Fatalf("scalar = %v want %v", got, want)
	}
}

func TestP7xSecureScalarRedrawsAZeroReduction(t *testing.T) {
	old := rand.Reader
	defer func() { rand.Reader = old }()
	l := make([]byte, 32)
	MpcEcL.FillBytes(l)
	five := make([]byte, 32)
	five[31] = 5
	rand.Reader = &n4vChunkReader{[][]byte{l, five}}
	if got := MpcSecureOtRandom().Scalar(); got.Cmp(big.NewInt(5)) != 0 {
		t.Fatalf("a scalar of zero is never returned: %v", got)
	}
}

func TestP7xBindingSenderIndexIsAUint32(t *testing.T) {
	b := lane1OtGoodBinding()
	b.SenderIndex = 0xffffffff
	if _, err := MpcBindingBytes(b); err != nil {
		t.Errorf("the largest uint32 is valid: %v", err)
	}
	b.SenderIndex = 0x100000000
	if _, err := MpcBindingBytes(b); err == nil || !strings.Contains(err.Error(), "senderIndex must be a uint32") {
		t.Errorf("2^32 is not a uint32: %v", err)
	}
}

func TestP7xBaseOtDecryptCountsEachVectorSeparately(t *testing.T) {
	var abort *MpcBaseOtAbort
	pad := make([]byte, 32)
	one := MpcOtPair{make([]byte, 8), make([]byte, 8)}
	cases := map[string]struct {
		pads [][]byte
		ct   []MpcOtPair
		com  []MpcOtPair
	}{
		"ciphertexts":  {[][]byte{pad}, nil, []MpcOtPair{one}},
		"commitments":  {[][]byte{pad}, []MpcOtPair{one}, nil},
		"pads":         {nil, []MpcOtPair{one}, []MpcOtPair{one}},
	}
	for name, c := range cases {
		_, err := MpcBaseOtReceiverDecrypt([]int{0}, c.pads, c.ct, c.com)
		if !errors.As(err, &abort) || !strings.Contains(err.Error(), "count does not match") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestP7xBaseOtRefusesABadBinding(t *testing.T) {
	b := lane1OtBadBinding()
	res, err := MpcBaseOT([]MpcOtPair{{make([]byte, 4), make([]byte, 4)}}, []int{0}, lane1OtRng(61), nil, &b)
	if err == nil || res != nil {
		t.Fatalf("%v %v", res, err)
	}
}

func TestP7xKosChiWordsRefusesAColumnWiderThanTheMatrix(t *testing.T) {
	wide := new(big.Int).Lsh(big.NewInt(1), 40)
	if w, err := MpcKosChiWords([]byte("k"), 0, []*big.Int{wide}, 8, nil); err == nil || w != nil {
		t.Fatalf("%v %v", w, err)
	}
	if w, err := MpcKosChiWords([]byte("k"), 0, []*big.Int{big.NewInt(3)}, 8, nil); err != nil || len(w) != 8*4 {
		t.Fatalf("%d %v", len(w), err)
	}
}

func TestP7xRespondRefusesEachMalformedKosValue(t *testing.T) {
	lim := new(big.Int).Lsh(big.NewInt(1), 128)
	for name, mut := range map[string]func(m *MpcExtRoundMsg){
		"nil x":        func(m *MpcExtRoundMsg) { m.X = nil },
		"nil t":        func(m *MpcExtRoundMsg) { m.TComb = nil },
		"negative x":   func(m *MpcExtRoundMsg) { m.X = big.NewInt(-1) },
		"x at 2^128":   func(m *MpcExtRoundMsg) { m.X = new(big.Int).Set(lim) },
		"negative t":   func(m *MpcExtRoundMsg) { m.TComb = big.NewInt(-1) },
		"t at 2^128":   func(m *MpcExtRoundMsg) { m.TComb = new(big.Int).Set(lim) },
	} {
		cc := lane1OtChannel(t, 62)
		mm, _, err := cc.recv.Begin([]int{0})
		if err != nil {
			t.Fatal(err)
		}
		mut(mm)
		if _, _, err := cc.send.Respond(mm, []uint64{1}, []uint64{2}); err == nil || !strings.Contains(err.Error(), "malformed (x, t)") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestP7xExtendSurfacesEachStageFailure(t *testing.T) {
	one, two := []*big.Int{big.NewInt(1)}, []*big.Int{big.NewInt(2)}
	bad := []*big.Int{big.NewInt(-1)}

	c := lane1OtChannel(t, 63)
	if _, err := c.Extend([]int{0}, []*big.Int{big.NewInt(1), big.NewInt(2)}, []*big.Int{big.NewInt(3), big.NewInt(4)}); err == nil || !strings.Contains(err.Error(), "OtChannel.extend: length mismatch") {
		t.Errorf("both vectors longer than the choices: %v", err)
	}
	if _, err := c.Extend([]int{2}, one, two); err == nil || !strings.Contains(err.Error(), "choice bit 0 must be 0 or 1") {
		t.Errorf("choice bit: %v", err)
	}
	if _, err := c.Extend([]int{0}, bad, two); err == nil || !strings.Contains(err.Error(), "message 0") {
		t.Errorf("msg0: %v", err)
	}
	if _, err := c.Extend([]int{0}, one, bad); err == nil || !strings.Contains(err.Error(), "message 0") {
		t.Errorf("msg1: %v", err)
	}

	c = lane1OtChannel(t, 64)
	c.TamperU = func(u []*big.Int, round int) { u[0] = new(big.Int).Xor(u[0], big.NewInt(1)) }
	if out, err := c.Extend([]int{0}, one, two); err == nil || out != nil {
		t.Errorf("a tampered column must fail the KOS check: %v %v", out, err)
	}

	c = lane1OtChannel(t, 65)
	c.recv.rowsDone = 1 << 53
	if out, err := c.Extend([]int{0}, one, two); err == nil || out != nil || !strings.Contains(err.Error(), "tweak offset") {
		t.Errorf("the receiver's finish must surface its failure: %v %v", out, err)
	}
}
