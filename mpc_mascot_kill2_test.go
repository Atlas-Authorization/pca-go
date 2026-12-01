package pca

import (
	"math/big"
	"testing"
)

// mpc_mascot.go GenAuthTriple: the OT transcript log and the product claims are released after the round.
func TestN1xMascotGenAuthTripleReleasesLog(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.GenAuthTriple(); err != nil {
		t.Fatal(err)
	}
	if o.log != nil || o.claims != nil {
		t.Fatalf("log %v claims %v", o.log, o.claims)
	}
}

// mpc_mascot.go CheckInputConsistency: an input with the wrong number of value shares OR the wrong number of MAC shares is refused.
func TestN1xMascotInputConsistencyShape(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(3, big.NewInt(11), nil)
	if err != nil {
		t.Fatal(err)
	}
	in, err := o.AuthInput(big.NewInt(42), 1)
	if err != nil {
		t.Fatal(err)
	}
	const want = "checkInputConsistency: input party count mismatch"
	shortMac := MpcAuthSV{Value: in.Value, Mac: in.Mac[:2]}
	shortVal := MpcAuthSV{Value: in.Value[:2], Mac: in.Mac}
	for name, bad := range map[string]MpcAuthSV{"short mac": shortMac, "short value": shortVal} {
		if err := o.CheckInputConsistency([]MpcAuthSV{bad}); err == nil || err.Error() != want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// mpc_mascot.go attribute: with no transcript recorded it still returns the abort, blaming nobody.
func TestN1xMascotAttributeWithoutLog(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), nil)
	if err != nil {
		t.Fatal(err)
	}
	err = o.attribute(&MpcMacCheckAbort{Msg: "m"})
	ab, ok := err.(*MpcOfflineCheatingAbort)
	if !ok || len(ab.Blamed) != 0 {
		t.Fatalf("%T %v", err, err)
	}
}
