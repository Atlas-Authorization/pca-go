package pca

import (
	"math/big"
	"testing"

	ed "filippo.io/edwards25519"
)

func TestN3yMpcEncodeUColumnWidthRoundsUp(t *testing.T) {
	// 9 rows need two bytes per column: a value above 255 survives the round trip
	u := make([]*big.Int, MpcOtKappa)
	for i := range u {
		u[i] = big.NewInt(0x100 + int64(i))
	}
	raw := mpcEncodeU(&MpcExtRoundMsg{U: u, X: big.NewInt(1), TComb: big.NewInt(2)}, 9)
	got, err := mpcDecodeU(raw, 9)
	if err != nil {
		t.Fatal(err)
	}
	for i := range u {
		if got.U[i].Cmp(u[i]) != 0 {
			t.Fatalf("column %d: %v", i, got.U[i])
		}
	}
}

func TestN3yMpcDecodeYRefusesABadFirstHalf(t *testing.T) {
	good := MpcB64(make([]byte, 8))
	if _, err := mpcDecodeY(map[string]any{"y0": 5, "y1": good}, 1); err == nil || err.Error() != "bad base64" {
		t.Fatalf("got %v", err)
	}
}

func TestN3yMpcOfflineRefusesAnUnparsableProofPoint(t *testing.T) {
	g := MpcPtJ(ed.NewGeneratorPoint())
	raw := map[string]any{"U": "zz", "z": "1", "S": g}
	if err := mpcKillFirstRound(t, raw); err == nil || err.Error() != "bad point" {
		t.Fatalf("got %v", err)
	}
}
