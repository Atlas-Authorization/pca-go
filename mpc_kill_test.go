package pca

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"math/big"
	"testing"
)

func l4cBigs(vs ...int64) []*big.Int {
	out := make([]*big.Int, len(vs))
	for i, v := range vs {
		out[i] = big.NewInt(v)
	}
	return out
}

func TestL4cMpcDefaultQ(t *testing.T) {
	if MpcDefaultQ != 100 {
		t.Fatalf("MpcDefaultQ = %d", MpcDefaultQ)
	}
}

func TestL4cMpcAddPublicSVNeedsShares(t *testing.T) {
	if _, err := MpcAddPublicSV(nil, big.NewInt(1)); err == nil || err.Error() != "addPublicSV: no shares" {
		t.Fatalf("got %v", err)
	}
}

func TestL4cBeaverMulChecksTheTripleShape(t *testing.T) {
	const msg = "beaverMul: triple party count differs from the operands"
	// no parties and a nil part: only the nil check sees it
	if _, err := MpcBeaverMul(nil, nil, &MpcTriple{}, nil); err == nil || err.Error() != msg {
		t.Fatalf("nil parts: %v", err)
	}
	// a part with another party count
	tr := &MpcTriple{A: l4cBigs(0, 0), B: l4cBigs(0, 0), C: l4cBigs(0, 0, 0)}
	if _, err := MpcBeaverMul(l4cBigs(1, 1), l4cBigs(1, 1), tr, nil); err == nil || err.Error() != msg {
		t.Fatalf("length: %v", err)
	}
}

func TestL4cBeaverMulWorksWithoutATranscript(t *testing.T) {
	tr := &MpcTriple{A: l4cBigs(0), B: l4cBigs(0), C: l4cBigs(0)}
	z, err := MpcBeaverMul(l4cBigs(3), l4cBigs(4), tr, nil)
	if err != nil || len(z) != 1 || z[0].Cmp(big.NewInt(12)) != 0 {
		t.Fatalf("%v %v", z, err)
	}
	var tx []MpcOpenedMsg
	if _, err := MpcBeaverMul(l4cBigs(3), l4cBigs(4), tr, &tx); err != nil || len(tx) != 2 || tx[0].Label != "d" || tx[1].Label != "e" {
		t.Fatalf("transcript %v %v", tx, err)
	}
}

func TestL4cQuantizeNonFiniteIsTheWorstCase(t *testing.T) {
	for _, r := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if q := MpcQuantizeR(r, 5); q != 5 {
			t.Errorf("MpcQuantizeR(%v, 5) = %d", r, q)
		}
	}
}

func TestL4cMacSoundnessBitsKeepsTheExactLogarithm(t *testing.T) {
	p := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 40), big.NewInt(1))
	d, _ := new(big.Float).SetInt(p).Float64()
	if got, want := MpcMacSoundnessBits(1, p), math.Log2(d)-1; got != want {
		t.Fatalf("a modulus just above a power of two is not snapped to it: %v want %v", got, want)
	}
}

func TestL4cSetupMacKeyCountBounds(t *testing.T) {
	rng := MpcSecureFieldRng{}
	if _, err := MpcSetupMac(1, rng, 16); err != nil {
		t.Fatalf("16 keys: %v", err)
	}
	for _, k := range []int{0, 17} {
		if _, err := MpcSetupMac(1, rng, k); err == nil || err.Error() != "setupMac: keys must be an integer in [1, 16]" {
			t.Errorf("keys %d: %v", k, err)
		}
	}
}

func TestL4cAuthOperandsMustAgree(t *testing.T) {
	two := MpcAuthSV{Value: l4cBigs(1, 2), Mac: l4cBigs(1, 2)}
	one := MpcAuthSV{Value: l4cBigs(1), Mac: l4cBigs(1)}
	if _, err := MpcAddAuth(two, one); err == nil || err.Error() != "authenticated shared values must have the same party count" {
		t.Fatalf("party count: %v", err)
	}
	withKey := MpcAuthSV{Value: l4cBigs(1, 2), Mac: l4cBigs(1, 2), ExtraMac: [][]*big.Int{l4cBigs(1, 2)}}
	if _, err := MpcAddAuth(two, withKey); err == nil || err.Error() != "authenticated shared values must carry the same number of MAC keys" {
		t.Fatalf("key count: %v", err)
	}
}

func TestL4cAddPublicAuthChecksTheKeyCount(t *testing.T) {
	ctx, err := MpcSetupMac(2, MpcSecureFieldRng{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	x := MpcAuthSV{Value: l4cBigs(1, 2), Mac: l4cBigs(1, 2), ExtraMac: [][]*big.Int{l4cBigs(1, 2)}}
	if _, err := MpcAddPublicAuth(x, big.NewInt(1), ctx); err == nil || err.Error() != "addPublicAuth: shared value and MAC context disagree on the key count" {
		t.Fatalf("got %v", err)
	}
}

func TestL4cCommitHashesTheHexOfValueAndNonce(t *testing.T) {
	h := sha256.Sum256([]byte("ff:1"))
	if got := mpcCommit(big.NewInt(255), big.NewInt(1)); got != hex.EncodeToString(h[:]) {
		t.Fatalf("got %s", got)
	}
}
