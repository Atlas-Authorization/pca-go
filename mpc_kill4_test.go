package pca

import (
	"math/big"
	"testing"
)

func k2xMpcCtx(t *testing.T, seed int64) (*MpcMacContext, *MpcFieldRng) {
	t.Helper()
	rng := NewMpcFieldRng(big.NewInt(seed))
	ctx, err := MpcSetupMac(2, rng, MpcMacKeys)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, rng
}

func TestK2xMpcFieldRandomSelectsBySeed(t *testing.T) {
	if _, ok := MpcFieldRandom(nil).(MpcSecureFieldRng); !ok {
		t.Errorf("a nil seed is the CSPRNG: %T", MpcFieldRandom(nil))
	}
	if _, ok := MpcFieldRandom(big.NewInt(1)).(*MpcFieldRng); !ok {
		t.Errorf("a seed is the reproducible source: %T", MpcFieldRandom(big.NewInt(1)))
	}
}

// A deviation for another opening does not stop the scan for the one that matches.
func TestK2xMpcOpenScansPastOtherDeviations(t *testing.T) {
	ctx, rng := k2xMpcCtx(t, 21)
	x, _ := MpcAuthShare(big.NewInt(7), ctx, rng)
	eng, err := NewMpcSpdzEngine(ctx, []MpcDeviation{
		{OpenIndex: 5, Party: 0, ValueDelta: big.NewInt(1)},
		{OpenIndex: 0, Party: 0, ValueDelta: big.NewInt(5)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := eng.Open(x, "o"); err != nil || v.Int64() != 12 {
		t.Fatalf("got %v %v", v, err)
	}
}

// A deviation names the MAC key it tampers with; one beyond the keys is refused.
func TestK2xMpcDeviationMacKeyIsRangeChecked(t *testing.T) {
	ctx, rng := k2xMpcCtx(t, 22)
	x, _ := MpcAuthShare(big.NewInt(7), ctx, rng)
	bad := 9
	eng, err := NewMpcSpdzEngine(ctx, []MpcDeviation{{OpenIndex: 0, Party: 0, MacDelta: big.NewInt(1), MacKey: &bad}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Open(x, "o"); err == nil || err.Error() != "Deviation.macKey out of range" {
		t.Fatalf("got %v", err)
	}
}

func TestK2xMpcGenTriplePartnersBounds(t *testing.T) {
	ctx, rng := k2xMpcCtx(t, 23)
	tr, err := MpcGenTripleWithPartners(ctx, rng, 8, nil)
	if err != nil || len(tr.Partners) != 8 {
		t.Fatalf("eight partners are allowed: %v", err)
	}
	if _, err := MpcGenTripleWithPartners(ctx, rng, 9, nil); err == nil || err.Error() != "genTripleWithPartners: partners must be in [1, 8]" {
		t.Fatalf("nine partners: %v", err)
	}
}

// A failed d opening is returned.
func TestK2xMpcBeaverMulAuthReportsAFailedDOpening(t *testing.T) {
	ctx, rng := k2xMpcCtx(t, 24)
	x, _ := MpcAuthShare(big.NewInt(3), ctx, rng)
	y, _ := MpcAuthShare(big.NewInt(4), ctx, rng)
	tr, err := MpcGenAuthTriple(ctx, rng)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewMpcSpdzEngine(ctx, []MpcDeviation{{OpenIndex: 0, Party: 9}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MpcBeaverMulAuth(x, y, tr, ctx, eng, "m"); err == nil || err.Error() != "Deviation.party out of range" {
		t.Fatalf("got %v", err)
	}
}
