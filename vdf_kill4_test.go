package pca

import (
	"math/big"
	"strings"
	"testing"
)

func p6xBig(t *testing.T, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		t.Fatalf("bad integer %q", s)
	}
	return v
}

func TestP6xVdfIsPerfectSquareOfNegatives(t *testing.T) {
	for _, c := range []struct {
		n    int64
		want bool
	}{{-4, false}, {-1, false}, {0, true}, {4, true}, {5, false}, {9, true}} {
		if got := vdfIsPerfectSquare(big.NewInt(c.n)); got != c.want {
			t.Errorf("vdfIsPerfectSquare(%d) = %v, want %v", c.n, got, c.want)
		}
	}
}

func TestP6xVdfIsProbablePrimeSmallAndNegative(t *testing.T) {
	for _, c := range []struct {
		n    int64
		want bool
	}{{-101, false}, {-7, false}, {0, false}, {1, false}, {2, true}, {3, true}, {91, false}, {97, true}, {100, false}, {101, true}} {
		if got := VdfIsProbablePrime(big.NewInt(c.n)); got != c.want {
			t.Errorf("VdfIsProbablePrime(%d) = %v, want %v", c.n, got, c.want)
		}
	}
}

func TestP6xVdfHashToPrimeErrorsAndPinnedWidths(t *testing.T) {
	x := p6xBig(t, "17378361671739742")
	y := p6xBig(t, "806426058925333146200364")
	n := p6xBig(t, "1000036000099")
	if p, err := VdfHashToPrime(x, y, -1, n, 16); err == nil || p != nil {
		t.Errorf("negative steps: %v %v", p, err)
	}
	if p, err := VdfHashToPrime(x, y, 0, new(big.Int), 16); err == nil || p != nil || err.Error() != "Division by zero" {
		t.Errorf("zero modulus: %v %v", p, err)
	}
	if p, err := VdfHashToPrime(x, y, 0, big.NewInt(-7), 16); err == nil || p != nil || !strings.Contains(err.Error(), "negative value") {
		t.Errorf("negative modulus: %v %v", p, err)
	}
	// one more bit than a whole number of bytes: the candidate is drawn from ceil(bits/8) bytes
	for _, c := range []struct {
		bits float64
		want int64
	}{{9, 349}, {17, 69263}} {
		p, err := VdfHashToPrime(x, y, 0, n, c.bits)
		if err != nil || p.Int64() != c.want {
			t.Errorf("bits %v: %v %v, want %d", c.bits, p, err, c.want)
		}
	}
}

func TestP6xVdfSequentialSquareModulusTwo(t *testing.T) {
	y, err := VdfSequentialSquare(big.NewInt(3), 2, big.NewInt(2))
	if err != nil || y.Int64() != 1 {
		t.Fatalf("%v %v", y, err)
	}
	if _, err = VdfSequentialSquare(big.NewInt(3), 2, big.NewInt(1)); err == nil {
		t.Fatal("a modulus of 1 is refused")
	}
	if y, err = VdfSequentialSquare(big.NewInt(3), -1, big.NewInt(7)); err == nil || y != nil {
		t.Fatalf("negative steps: %v %v", y, err)
	}
}

func TestP6xVdfVerifyIsTotalWhenTheChallengeDerivationPanics(t *testing.T) {
	n := p6xBig(t, "1000036000099")
	x := big.NewInt(12345)
	y, pi, err := VdfEval(x, 5, n)
	if err != nil {
		t.Fatal(err)
	}
	if v := VdfVerifyDetailed(x, y, pi, 5, n); !v.OK {
		t.Fatalf("an honest proof verifies: %v", v)
	}
	orig := vdfHashToPrimeFn
	defer func() { vdfHashToPrimeFn = orig }()
	vdfHashToPrimeFn = func(*big.Int, *big.Int, float64, *big.Int, float64) (*big.Int, error) { panic("boom") }
	if v := VdfVerifyDetailed(x, y, pi, 5, n); v.OK || v.Reason != "malformed-input" {
		t.Fatalf("%v", v)
	}
}

func TestP6xVdfDevSetupWithTheSystemRandomnessAndByteCounts(t *testing.T) {
	n, p, q, err := VdfInsecureDevSetup(32, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.BitLen() != 16 || q.BitLen() != 16 || new(big.Int).Mul(p, q).Cmp(n) != 0 {
		t.Fatalf("p %d bits, q %d bits", p.BitLen(), q.BitLen())
	}
	base := vdfKillStream("p6x-bytes")
	var asked []int
	rnd := func(k int) []byte {
		asked = append(asked, k)
		return base(k)
	}
	if _, _, _, err = VdfInsecureDevSetup(33, rnd); err != nil {
		t.Fatal(err)
	}
	if len(asked) == 0 || asked[0] != 2 {
		t.Fatalf("a 16-bit prime is drawn from 2 bytes: %v", asked)
	}
	for _, k := range asked {
		if k != 2 && k != 3 {
			t.Fatalf("a 16 or 17-bit prime is drawn from 2 or 3 bytes: %v", asked)
		}
	}
}
