package pca

import (
	"errors"
	"fmt"
	"math/big"
	"testing"
)

var errN1yBaseOt = errors.New("n1y base ot down")

// n1yBreakChannels replaces every ordered-pair OT channel with one whose base OT always fails.
func n1yBreakChannels(o *MpcNoDealerOffline) {
	for i := 0; i < o.n; i++ {
		for j := 0; j < o.n; j++ {
			if i != j {
				o.channels[fmt.Sprintf("%d->%d", i, j)] = NewMpcOtChannel(nil, func([]MpcOtPair, []int, MpcOtRandom) ([][]byte, error) {
					return nil, errN1yBaseOt
				}, nil)
			}
		}
	}
}

// mpc_mascot.go rawTripleWithPartners: a failure of the second multiplication batch is returned, not swallowed.
func TestN1yMascotRawTripleSecondBatchError(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	hook := func(u []*big.Int, round int) {
		calls++
		if calls == 2 { // the first batch does exactly two extensions (0->1, 1->0); break the channels for the second
			n1yBreakChannels(o)
		}
	}
	o.channel(0, 1).TamperU = hook
	o.channel(1, 0).TamperU = hook
	tr, err := o.rawTripleWithPartners(1)
	if err != errN1yBaseOt || tr != nil {
		t.Fatalf("%v %v", tr, err)
	}
	if calls != 2 {
		t.Fatalf("extensions %d", calls)
	}
}

// mpc_mascot.go CheckInputConsistency: a failure authenticating the random combiner is returned.
func TestN1yMascotInputConsistencyAuthError(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), nil)
	if err != nil {
		t.Fatal(err)
	}
	in, err := o.AuthInput(big.NewInt(42), 1)
	if err != nil {
		t.Fatal(err)
	}
	n1yBreakChannels(o)
	if err := o.CheckInputConsistency([]MpcAuthSV{in}); err != errN1yBaseOt {
		t.Fatalf("%v", err)
	}
}
