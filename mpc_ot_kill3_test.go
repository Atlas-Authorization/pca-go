package pca

import (
	"errors"
	"math/big"
	"strings"
	"testing"
)

func TestK13xRespondAcceptsZeroKosValuesUntilTheCorrelationCheck(t *testing.T) {
	cases := map[string]func(m *MpcExtRoundMsg){
		"x zero": func(m *MpcExtRoundMsg) { m.X = new(big.Int) },
		"t zero": func(m *MpcExtRoundMsg) { m.TComb = new(big.Int) },
	}
	for name, mutate := range cases {
		cc := lane1OtChannel(t, 51)
		mm, _, err := cc.recv.Begin([]int{0})
		if err != nil {
			t.Fatal(err)
		}
		mutate(mm)
		_, _, err = cc.send.Respond(mm, []uint64{1}, []uint64{2})
		var abort *MpcMalOtAbort
		if !errors.As(err, &abort) || !strings.Contains(err.Error(), "correlation check FAILED") || strings.Contains(err.Error(), "malformed") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestK13xChannelNilRngIsTheCSPRNG(t *testing.T) {
	c := NewMpcOtChannel(nil, nil, nil)
	out, err := c.Extend([]int{1, 0}, []*big.Int{big.NewInt(1), big.NewInt(2)}, []*big.Int{big.NewInt(3), big.NewInt(4)})
	if err != nil || len(out.Received) != 2 || out.Received[0].Int64() != 3 || out.Received[1].Int64() != 2 {
		t.Fatalf("%v %+v", err, out)
	}
}

func TestK13xChannelUsesTheGivenBinding(t *testing.T) {
	b := lane1OtGoodBinding()
	c := NewMpcOtChannel(lane1OtRng(52), nil, &b)
	out, err := c.Extend([]int{0, 1}, []*big.Int{big.NewInt(5), big.NewInt(6)}, []*big.Int{big.NewInt(7), big.NewInt(8)})
	if err != nil || len(out.Received) != 2 || out.Received[0].Int64() != 5 || out.Received[1].Int64() != 8 {
		t.Fatalf("%v %+v", err, out)
	}
}

func TestK13xChannelSetupSurfacesBaseOtFailures(t *testing.T) {
	sentinel := errors.New("k13x base ot failed")
	fail := func(messages []MpcOtPair, choices []int, rng MpcOtRandom) ([][]byte, error) { return nil, sentinel }
	c := NewMpcOtChannel(lane1OtRng(53), fail, nil)
	if _, err := c.Selector(); err != sentinel {
		t.Fatalf("a custom base OT error is returned as is: %v", err)
	}
	short := func(messages []MpcOtPair, choices []int, rng MpcOtRandom) ([][]byte, error) { return nil, nil }
	c = NewMpcOtChannel(lane1OtRng(54), short, nil)
	if _, err := c.Selector(); err == nil || !strings.Contains(err.Error(), "wrong base-OT output size") {
		t.Fatalf("wrong seed count: %v", err)
	}
	good := lane1OtGoodBinding()
	c = NewMpcOtChannel(&lane1OtScalarThenZero{}, nil, &good)
	if _, err := c.Selector(); err == nil {
		t.Fatal("the built-in base OT failure must be returned")
	}
}
