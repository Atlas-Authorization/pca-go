package blstkit

import "testing"

// gkGT is a valid GT element (the pairing of the two generators).
func gkGT(t *testing.T) []byte {
	t.Helper()
	e, ok := gtPairing([][]byte{g1Bytes(abeG1)}, [][]byte{g2Bytes(bbsBP2)})
	if !ok {
		t.Fatal("pairing refused")
	}
	return e
}

// TestGtKillMulPowLengthGuards: a wrong length in EITHER operand refuses, even when the other is well formed (an over-long slice
// still holds a valid prefix, so a guard that needed both to be wrong would compute and succeed).
func TestGtKillMulPowLengthGuards(t *testing.T) {
	e := gkGT(t)
	long := append(append([]byte(nil), e...), 0)
	if _, ok := gtMul(e, e); !ok {
		t.Fatal("valid mul refused")
	}
	if out, ok := gtMul(long, e); ok || out != nil {
		t.Fatal("over-long first operand accepted")
	}
	if out, ok := gtMul(e, long); ok || out != nil {
		t.Fatal("over-long second operand accepted")
	}
	k := make([]byte, 32)
	k[31] = 3
	if _, ok := gtPow(e, k); !ok {
		t.Fatal("valid pow refused")
	}
	if out, ok := gtPow(long, k); ok || out != nil {
		t.Fatal("over-long base accepted")
	}
	if out, ok := gtPow(e, append(append([]byte(nil), k...), 0)); ok || out != nil {
		t.Fatal("over-long exponent accepted")
	}
	if out, ok := gtPow(e, k[:31]); ok || out != nil {
		t.Fatal("short exponent accepted")
	}
}

// TestGtKillPairingShapeGuards: empty input, mismatched counts and a wrong length in one slot only are refused.
func TestGtKillPairingShapeGuards(t *testing.T) {
	g1, g2 := g1Bytes(abeG1), g2Bytes(bbsBP2)
	if out, ok := gtPairing(nil, nil); ok || out != nil {
		t.Fatal("empty pairing accepted")
	}
	if out, ok := gtPairing([][]byte{g1}, nil); ok || out != nil {
		t.Fatal("count mismatch accepted")
	}
	if out, ok := gtPairing([][]byte{g1}, [][]byte{g2, g2}); ok || out != nil {
		t.Fatal("count mismatch accepted")
	}
	if out, ok := gtPairing([][]byte{append(append([]byte(nil), g1...), 0)}, [][]byte{g2}); ok || out != nil {
		t.Fatal("over-long G1 accepted")
	}
	if out, ok := gtPairing([][]byte{g1}, [][]byte{append(append([]byte(nil), g2...), 0)}); ok || out != nil {
		t.Fatal("over-long G2 accepted")
	}
}
