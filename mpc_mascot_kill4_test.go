package pca

import (
	"errors"
	"math/big"
	"testing"
)

// mpc_mascot.go OtShareMultiply: a failure of the OT batch is returned, with no shares.
func TestK6xMascotOtShareMultiplyError(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), nil)
	if err != nil {
		t.Fatal(err)
	}
	n1yBreakChannels(o)
	z, err := o.OtShareMultiply([]*big.Int{big.NewInt(1), big.NewInt(2)}, []*big.Int{big.NewInt(3), big.NewInt(4)})
	if err != errN1yBaseOt || z != nil {
		t.Fatalf("%v %v", z, err)
	}
}

// mpc_mascot.go GenAuthTriple: a failure building the raw triple is returned.
func TestK6xMascotGenAuthTripleRawError(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), nil)
	if err != nil {
		t.Fatal(err)
	}
	n1yBreakChannels(o)
	tr, err := o.GenAuthTriple()
	if err != errN1yBaseOt || tr != nil {
		t.Fatalf("%v %v", tr, err)
	}
}

// mpc_mascot.go GenAuthTriple: product claims left over from an earlier call are discarded before the round, so they cannot blame anyone.
func TestK6xMascotGenAuthTripleDropsStaleClaims(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), &MpcNoDealerOptions{Deviation: &MpcOfflineDeviation{ProductMul: 0, Delta: big.NewInt(1)}})
	if err != nil {
		t.Fatal(err)
	}
	o.claims = []mpcProductClaim{{claimed: []*big.Int{big.NewInt(1), big.NewInt(2)}, implied: []*big.Int{big.NewInt(1), big.NewInt(3)}}}
	_, err = o.GenAuthTriple()
	var ab *MpcOfflineCheatingAbort
	if !errors.As(err, &ab) {
		t.Fatalf("want an offline cheating abort, got %v", err)
	}
	if len(ab.Blamed) != 1 || ab.Blamed[0] != 0 {
		t.Fatalf("blamed %v, want [0]", ab.Blamed)
	}
}
