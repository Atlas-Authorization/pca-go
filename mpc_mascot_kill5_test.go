package pca

import (
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
)

func TestP4xMascotPartyAndPartnerBounds(t *testing.T) {
	one := 1
	if _, err := MpcMakeNoDealerOffline(MpcMaxParties, big.NewInt(1), &MpcNoDealerOptions{MacKeys: &one}); err != nil {
		t.Fatalf("n = %d: %v", MpcMaxParties, err)
	}
	for _, n := range []int{0, MpcMaxParties + 1} {
		if _, err := MpcMakeNoDealerOffline(n, big.NewInt(1), nil); err == nil || err.Error() != "NoDealerOffline: n must be a positive integer" {
			t.Errorf("n = %d: %v", n, err)
		}
	}
	for _, p := range []int{1, 8} {
		if _, err := MpcMakeNoDealerOffline(2, big.NewInt(1), &MpcNoDealerOptions{SacrificePartners: &p}); err != nil {
			t.Errorf("sacrificePartners %d: %v", p, err)
		}
	}
	for _, p := range []int{0, 9} {
		if _, err := MpcMakeNoDealerOffline(2, big.NewInt(1), &MpcNoDealerOptions{SacrificePartners: &p}); err == nil ||
			err.Error() != "NoDealerOffline: sacrificePartners must be an integer in [1, 8]" {
			t.Errorf("sacrificePartners %d: %v", p, err)
		}
	}
}

func TestP4xMascotMustHexPanicsOnABadConstant(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a non-hex constant must panic")
		}
	}()
	mpcMustHex("zz")
}

func TestP4xMascotMulBatchRecordsEveryOrderedPair(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), nil)
	if err != nil {
		t.Fatal(err)
	}
	o.log = &[]mpcOtRecord{}
	if _, err := o.OtShareMultiply([]*big.Int{big.NewInt(1), big.NewInt(2)}, []*big.Int{big.NewInt(3), big.NewInt(4)}); err != nil {
		t.Fatal(err)
	}
	got := []int{}
	for _, r := range *o.log {
		if len(r.received) == 0 || len(r.msg0) != len(r.received) || len(r.msg1) != len(r.received) {
			t.Fatalf("record shape: %v", r)
		}
		got = append(got, r.sender, r.receiverSide)
	}
	if !reflect.DeepEqual(got, []int{1, 0, 0, 1}) {
		t.Errorf("sender/receiver pairs %v", got)
	}
}

func TestP4xMascotNonSacrificeTripleReturnsTheRawError(t *testing.T) {
	off := false
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), &MpcNoDealerOptions{Sacrifice: &off})
	if err != nil {
		t.Fatal(err)
	}
	n1yBreakChannels(o)
	tr, err := o.GenAuthTriple()
	if err != errN1yBaseOt || tr != nil {
		t.Errorf("%v %v", tr, err)
	}
}

func TestP4xMascotInputConsistencyNeedsASoundMacContext(t *testing.T) {
	one := 1
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), &MpcNoDealerOptions{MacKeys: &one})
	if err != nil {
		t.Fatal(err)
	}
	in, err := o.AuthInput(big.NewInt(42), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.CheckInputConsistency([]MpcAuthSV{in}); err == nil || !strings.Contains(err.Error(), "statistical soundness") {
		t.Errorf("a single MAC key is below the soundness floor: %v", err)
	}
}

func TestP4xMascotInputConsistencyKeyCountMismatch(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(3, big.NewInt(11), nil)
	if err != nil {
		t.Fatal(err)
	}
	in, err := o.AuthInput(big.NewInt(42), 1)
	if err != nil {
		t.Fatal(err)
	}
	bad := MpcAuthSV{Value: in.Value, Mac: in.Mac}
	const want = "authenticated shared values must carry the same number of MAC keys"
	if err := o.CheckInputConsistency([]MpcAuthSV{bad}); err == nil || err.Error() != want {
		t.Errorf("got %v", err)
	}
}

// Two tampered inputs whose value changes cancel under equal coefficients are still caught: the coefficients are independent draws.
func TestP4xMascotInputConsistencyCoefficientsAreIndependent(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(3, big.NewInt(17), nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := o.AuthInput(big.NewInt(10), 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := o.AuthInput(big.NewInt(20), 1)
	if err != nil {
		t.Fatal(err)
	}
	ta := MpcAuthSV{Value: append([]*big.Int{}, a.Value...), Mac: a.Mac, ExtraMac: a.ExtraMac}
	tb := MpcAuthSV{Value: append([]*big.Int{}, b.Value...), Mac: b.Mac, ExtraMac: b.ExtraMac}
	ta.Value[0] = MpcFAdd(ta.Value[0], big.NewInt(1))
	tb.Value[0] = MpcFSub(tb.Value[0], big.NewInt(1))
	var ab *MpcMacCheckAbort
	if err := o.CheckInputConsistency([]MpcAuthSV{ta, tb}); !errors.As(err, &ab) {
		t.Errorf("cancelling tampers must abort, got %v", err)
	}
}

// p4xCoefRng draws real randomness except that, among the draws made directly by CheckInputConsistency after the first n, the
// first is zero and the second is one.
type p4xCoefRng struct {
	real  MpcFieldSource
	n     int
	calls int
}

func (z *p4xCoefRng) Next() *big.Int {
	name, _, _, _ := runtimeCaller1()
	if strings.HasSuffix(name, ".CheckInputConsistency") {
		z.calls++
		switch z.calls - z.n {
		case 1:
			return new(big.Int)
		case 2:
			return big.NewInt(1)
		}
	}
	return z.real.Next()
}

// A zero coefficient is replaced by exactly 1: tampers of +1 and -1 on two inputs then cancel when the second coefficient is 1.
func TestP4xMascotInputConsistencyZeroCoefficientBecomesOne(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(3, big.NewInt(19), nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := o.AuthInput(big.NewInt(10), 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := o.AuthInput(big.NewInt(20), 1)
	if err != nil {
		t.Fatal(err)
	}
	ta := MpcAuthSV{Value: append([]*big.Int{}, a.Value...), Mac: a.Mac, ExtraMac: a.ExtraMac}
	tb := MpcAuthSV{Value: append([]*big.Int{}, b.Value...), Mac: b.Mac, ExtraMac: b.ExtraMac}
	ta.Value[0] = MpcFAdd(ta.Value[0], big.NewInt(1))
	tb.Value[0] = MpcFSub(tb.Value[0], big.NewInt(1))
	o.rng = &p4xCoefRng{real: o.rng, n: o.n}
	if err := o.CheckInputConsistency([]MpcAuthSV{ta, tb}); err != nil {
		t.Errorf("coefficients (1, 1) leave the combined value unchanged, got %v", err)
	}
}
