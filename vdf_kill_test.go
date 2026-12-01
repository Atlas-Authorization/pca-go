package pca

// Behaviour tests for vdf.go that the reference corpus cannot reach: the corpus has no insecureDevSetup case (the registry is not
// replayed), no proof with T >= 256 (the challenge prime has 256 bits, so every earlier step has quotient bit 0 and pi stays 1),
// no challenge prime of a width that is not a multiple of eight, and no modulus whose smallest factor lies between 2^15 and 2^16.

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"math/big"
	"sync"
	"testing"
)

const vdfKillN = "1000036000099" // 1000003 * 1000033, the corpus's small modulus

func vdfKillBig(s string) *big.Int {
	n, _ := new(big.Int).SetString(s, 10)
	return n
}

// vdfKillStream is a deterministic randomBytes seam.
func vdfKillStream(seed string) func(n int) []byte {
	ctr := 0
	return func(n int) []byte {
		var out []byte
		for len(out) < n {
			ctr++
			h := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", seed, ctr)))
			out = append(out, h[:]...)
		}
		return out[:n]
	}
}

// vdfKillScript is a randomBytes seam whose call k (1-based) returns script(k); more than 60000 calls is a runaway loop.
func vdfKillScript(script func(call int) []byte) (func(n int) []byte, *int) {
	calls := 0
	return func(n int) []byte {
		calls++
		if calls > 60000 {
			panic("vdfKillScript: runaway loop, more than 60000 calls")
		}
		return script(calls)
	}, &calls
}

// vdfKillPrimes16 are the two largest odd 16-bit primes, greater first, as the two bytes randPrime(16) reads.
func vdfKillPrimes16() (a, b []byte, av, bv int64) {
	var found []int64
	for v := int64(65535); len(found) < 2; v -= 2 {
		if big.NewInt(v).ProbablyPrime(0) {
			found = append(found, v)
		}
	}
	enc := func(v int64) []byte { return []byte{byte(v >> 8), byte(v)} }
	return enc(found[0]), enc(found[1]), found[0], found[1]
}

var vdfKillComposite16 = []byte{0xFF, 0xFF} // 65535 = 3*5*17*257

func TestVdfKillSafeInt(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 9007199254740992, -9007199254740992, 1.5, -0.5} {
		if v, ok := vdfSafeInt(f); ok || v != 0 {
			t.Errorf("vdfSafeInt(%v) = %d, %v; want 0, false", f, v, ok)
		}
	}
	for _, c := range []struct {
		f float64
		w int64
	}{{0, 0}, {-3, -3}, {vdfMaxSafe, vdfMaxSafe}, {-vdfMaxSafe, -vdfMaxSafe}} {
		if v, ok := vdfSafeInt(c.f); !ok || v != c.w {
			t.Errorf("vdfSafeInt(%v) = %d, %v; want %d, true", c.f, v, ok, c.w)
		}
	}
}

func TestVdfKillRemAndUmod(t *testing.T) {
	if _, err := vdfRem(big.NewInt(5), new(big.Int)); err == nil || err.Error() != "Division by zero" {
		t.Fatalf("vdfRem by zero: %v", err)
	}
	if _, err := vdfUmod(big.NewInt(5), new(big.Int)); err == nil || err.Error() != "Division by zero" {
		t.Fatalf("vdfUmod by zero: %v", err)
	}
	for _, c := range []struct{ a, n, rem, umod int64 }{{-7, 3, -1, 2}, {7, 3, 1, 1}, {7, -3, 1, 0}, {-7, -3, -1, 0}, {0, 5, 0, 0}, {-6, 3, 0, 0}} {
		r, err := vdfRem(big.NewInt(c.a), big.NewInt(c.n))
		if err != nil || r.Int64() != c.rem {
			t.Errorf("vdfRem(%d, %d) = %v, %v; want %d", c.a, c.n, r, err, c.rem)
		}
		if c.n < 0 {
			continue // vdfUmod is only used with a positive modulus
		}
		u, err := vdfUmod(big.NewInt(c.a), big.NewInt(c.n))
		if err != nil || u.Int64() != c.umod {
			t.Errorf("vdfUmod(%d, %d) = %v, %v; want %d", c.a, c.n, u, err, c.umod)
		}
	}
}

func TestVdfKillUtf8(t *testing.T) {
	fffd := "\xEF\xBF\xBD"
	for _, c := range []struct{ in, want string }{
		{"", ""},
		{"abc", "abc"},
		{"\xC3\xA9", "\xC3\xA9"},
		{"\xEF\xBF\xBD", fffd},
		{"\xFF", fffd},
		{"a\xC3", "a" + fffd},
		{"\xED", fffd},
		{"\xED\xA0\x80", fffd},
		{"\xED\xBF\xBF", fffd},
		{"\xED\x9F\xBF", "\xED\x9F\xBF"},
		{"\xEE\x80\x80", "\xEE\x80\x80"},
		{"\xED\xA0", fffd + fffd},
		{"\xED\xA0A", fffd + fffd + "A"},
		{"\xED\xA0\x80\xED\xB0\x80", fffd + fffd},
		{"x\xED\xA0\x80y", "x" + fffd + "y"},
	} {
		if got := vdfUtf8(c.in); !bytes.Equal(got, []byte(c.want)) {
			t.Errorf("vdfUtf8(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestVdfKillUnitModpowBytes(t *testing.T) {
	for _, c := range []struct {
		v, n int64
		want bool
	}{{1, 1, false}, {1, 7, true}, {0, 7, false}, {7, 7, false}, {3, 9, false}, {2, 9, true}, {8, 9, true}, {-1, 9, false}} {
		if got := vdfIsUnit(big.NewInt(c.v), big.NewInt(c.n)); got != c.want {
			t.Errorf("vdfIsUnit(%d, %d) = %v", c.v, c.n, got)
		}
	}
	// modulus 1: every power is 0, even one the general path refuses (a negative exponent)
	if r, err := VdfModpow(big.NewInt(2), big.NewInt(-1), big.NewInt(1)); err != nil || r.Sign() != 0 {
		t.Errorf("modpow mod 1, exponent -1: %v, %v", r, err)
	}
	if r, err := VdfModpow(big.NewInt(3), big.NewInt(5), big.NewInt(2)); err != nil || r.Int64() != 1 {
		t.Errorf("3^5 mod 2 = %v, %v", r, err)
	}
	if r, err := VdfModpow(big.NewInt(-2), big.NewInt(3), big.NewInt(7)); err != nil || r.Int64() != 6 {
		t.Errorf("(-2)^3 mod 7 = %v, %v", r, err)
	}
	if _, err := VdfModpow(big.NewInt(2), big.NewInt(-1), big.NewInt(7)); err == nil {
		t.Error("negative exponent accepted")
	}
	if _, err := VdfModpow(big.NewInt(2), big.NewInt(1), new(big.Int)); err == nil {
		t.Error("zero modulus accepted")
	}
	if b, err := VdfBigIntToBytes(new(big.Int)); err != nil || !bytes.Equal(b, []byte{0}) {
		t.Errorf("bigIntToBytes(0) = %v, %v", b, err)
	}
	if b, err := VdfBigIntToBytes(big.NewInt(256)); err != nil || !bytes.Equal(b, []byte{1, 0}) {
		t.Errorf("bigIntToBytes(256) = %v, %v", b, err)
	}
	if _, err := VdfBigIntToBytes(big.NewInt(-1)); err == nil {
		t.Error("bigIntToBytes(-1) accepted")
	}
}

// The challenge prime has exactly `bits` bits: the mask drops the bytes' surplus bits (the corpus only uses multiples of eight).
func TestVdfKillHashToPrimeWidth(t *testing.T) {
	n := vdfKillBig(vdfKillN)
	for i := int64(2); i < 26; i++ {
		p, err := VdfHashToPrime(big.NewInt(i), big.NewInt(9), 1, n, 9)
		if err != nil {
			t.Fatal(err)
		}
		if p.BitLen() != 9 || !p.ProbablyPrime(0) {
			t.Fatalf("x=%d: challenge prime %v has %d bits (want a 9-bit prime)", i, p, p.BitLen())
		}
	}
}

// pi is only non-trivial from T = 256 on; every proof below is checked against the verifier's own equation.
func TestVdfKillProofBeyondChallengeWidth(t *testing.T) {
	n := vdfKillBig(vdfKillN)
	x := vdfKillBig("267573355339758507051892445428742683")
	for _, steps := range []float64{300, 400, 1000} {
		y, pi, err := VdfEval(x, steps, n)
		if err != nil {
			t.Fatal(err)
		}
		if want, _ := VdfSequentialSquare(x, steps, n); y.Cmp(want) != 0 {
			t.Fatalf("T=%v: y mismatch", steps)
		}
		if v := VdfVerifyDetailed(x, y, pi, steps, n); !v.OK {
			t.Errorf("T=%v: own proof refused: %s", steps, v.Reason)
		}
		cy, cpi, err := VdfEvalCanonical(x, steps, n)
		if err != nil {
			t.Fatal(err)
		}
		if v := VdfVerifyCanonicalDetailed(x, cy, cpi, steps, n); !v.OK {
			t.Errorf("T=%v: own canonical proof refused: %s", steps, v.Reason)
		}
	}
	// the proof of a different T must not verify
	y, pi, _ := VdfEval(x, 400, n)
	if VdfVerifyDetailed(x, y, pi, 401, n).OK {
		t.Error("a proof for T=400 verified for T=401")
	}
}

func TestVdfKillInternalErrors(t *testing.T) {
	if _, err := vdfWesolowskiProof(big.NewInt(5), 3, big.NewInt(7), new(big.Int)); err == nil {
		t.Error("vdfWesolowskiProof accepted a zero modulus")
	}
	if err := vdfCheckEvalInput(big.NewInt(5), new(big.Int)); err == nil {
		t.Error("vdfCheckEvalInput accepted a zero modulus")
	}
}

// x lies in [2, N): a hash that reduces to 0 or 1 is moved up by two.
func TestVdfKillDeriveInputRange(t *testing.T) {
	n := big.NewInt(5)
	for i := 0; i < 64; i++ {
		x, err := VdfDeriveTimelockInput("digest", n, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		if x.Cmp(big.NewInt(2)) < 0 || x.Cmp(n) >= 0 {
			t.Fatalf("beacon %d: x = %v outside [2, 5)", i, x)
		}
	}
}

func TestVdfKillCheckProductionModulus(t *testing.T) {
	if ok, why := VdfCheckProductionModulus(nil); ok || why != "modulus is not a bigint" {
		t.Errorf("nil: %v %q", ok, why)
	}
	if ok, why := VdfCheckProductionModulus(big.NewInt(3)); ok || why != "modulus is too small" {
		t.Errorf("3: %v %q", ok, why)
	}
	if ok, why := VdfCheckProductionModulus(big.NewInt(4)); ok || why != "modulus is below 2048 bits" {
		t.Errorf("4: %v %q", ok, why)
	}
}

var (
	vdfKillQOnce sync.Once
	vdfKillQ     *big.Int
)

// vdfKillBigPrime is a fixed 2048-bit prime (searched once, deterministically).
func vdfKillBigPrime() *big.Int {
	vdfKillQOnce.Do(func() {
		const bits = 2048
		rnd := vdfKillStream("vdf-kill-prime")
		for {
			c := new(big.Int).SetBytes(rnd(bits / 8))
			c.SetBit(c, bits-1, 1).SetBit(c, 0, 1)
			if c.ProbablyPrime(0) {
				vdfKillQ = c
				return
			}
		}
	})
	return vdfKillQ
}

// The screen refuses a smallest factor anywhere below 2^16 (not only below 2^15) and any prime in the list, not only 2 and 3.
func TestVdfKillScreenSmallFactors(t *testing.T) {
	q := vdfKillBigPrime()
	for _, p := range []int64{5, 7, 101, 65521} {
		n := new(big.Int).Mul(big.NewInt(p), q)
		if n.BitLen() < VdfMinProductionModulusBits {
			t.Fatalf("test modulus too short: %d bits", n.BitLen())
		}
		want := fmt.Sprintf("modulus has the small prime factor %d", p)
		if ok, why := VdfCheckProductionModulus(n); ok || why != want {
			t.Errorf("factor %d: %v %q, want %q", p, ok, why, want)
		}
	}
	// a modulus with no factor below 2^16 passes, and passes again from the cache
	n := new(big.Int).Mul(big.NewInt(65537), q)
	for i := 0; i < 2; i++ {
		if ok, why := VdfCheckProductionModulus(n); !ok || why != "" {
			t.Fatalf("call %d: %v %q", i, ok, why)
		}
	}
}

func TestVdfKillDevSetupSizes(t *testing.T) {
	if _, _, _, err := VdfInsecureDevSetup(31, nil); err == nil {
		t.Error("31 bits accepted")
	}
	// the default is VdfInsecureDevSetupBits (2048): two 1024-bit primes
	n, p, q, err := VdfInsecureDevSetup(0, vdfKillStream("default"))
	if err != nil {
		t.Fatal(err)
	}
	if p.BitLen() != 1024 || q.BitLen() != 1024 || new(big.Int).Mul(p, q).Cmp(n) != 0 {
		t.Errorf("default setup: p %d bits, q %d bits", p.BitLen(), q.BitLen())
	}
	// an odd width splits as bits/2 and the rest
	n, p, q, err = VdfInsecureDevSetup(33, vdfKillStream("odd"))
	if err != nil {
		t.Fatal(err)
	}
	if p.BitLen() != 16 || q.BitLen() != 17 || new(big.Int).Mul(p, q).Cmp(n) != 0 || !p.ProbablyPrime(0) || !q.ProbablyPrime(0) {
		t.Errorf("33-bit setup: p %v (%d bits), q %v (%d bits)", p, p.BitLen(), q, q.BitLen())
	}
	// the registered modulus is refused by the production screen with the dev reason
	n, _, _, err = VdfInsecureDevSetup(64, vdfKillStream("registry"))
	if err != nil {
		t.Fatal(err)
	}
	if !vdfMu.TryLock() {
		vdfMu.Unlock() // repair the state so the other tests do not hang
		t.Fatal("VdfInsecureDevSetup returned with the registry lock held")
	}
	vdfMu.Unlock()
	want := "modulus came from insecureDevSetup(): its factors are known, so it provides no delay"
	for i := 0; i < 2; i++ {
		if ok, why := VdfCheckProductionModulus(n); ok || why != want {
			t.Errorf("dev modulus, call %d: %v %q", i, ok, why)
		}
	}
	if err := vdfRequireProduction(n, false); err == nil {
		t.Error("the dev modulus passed vdfRequireProduction")
	}
	if err := vdfRequireProduction(n, true); err != nil {
		t.Errorf("allowInsecureDev refused: %v", err)
	}
}

// The generator is asked for at most 50000 candidates per prime, and a repeated prime is redrawn at most 8 times.
func TestVdfKillDevSetupRetryBounds(t *testing.T) {
	a, b, av, bv := vdfKillPrimes16()
	comp := vdfKillComposite16

	// the 50000th candidate is accepted, then q's first
	rnd, calls := vdfKillScript(func(c int) []byte {
		switch c {
		case 50000:
			return a
		case 50001:
			return b
		}
		return comp
	})
	n, p, q, err := VdfInsecureDevSetup(32, rnd)
	if err != nil || p.Int64() != av || q.Int64() != bv || n.Int64() != av*bv || *calls != 50001 {
		t.Fatalf("prime on the 50000th candidate: %v %v %v %v, %d calls", n, p, q, err, *calls)
	}

	// the 50001st is not asked for
	rnd, calls = vdfKillScript(func(c int) []byte {
		if c == 50001 {
			return a
		}
		return comp
	})
	if n, _, _, err := VdfInsecureDevSetup(32, rnd); err == nil || n != nil || *calls != 50000 {
		t.Fatalf("no prime in 50000 candidates: %v, %v, %d calls", n, err, *calls)
	}

	// q never yields a prime
	rnd, calls = vdfKillScript(func(c int) []byte {
		if c == 1 {
			return a
		}
		return comp
	})
	if n, _, _, err := VdfInsecureDevSetup(32, rnd); err == nil || n != nil || *calls != 50001 {
		t.Fatalf("q without a prime: %v, %v, %d calls", n, err, *calls)
	}

	// a constant prime: p == q, eight redraws (calls 3..10), then the error
	rnd, calls = vdfKillScript(func(int) []byte { return a })
	if n, _, _, err := VdfInsecureDevSetup(32, rnd); err == nil || n != nil || *calls != 10 {
		t.Fatalf("constant prime: %v, %v, %d calls", n, err, *calls)
	}

	// p == q once, the first redraw differs
	rnd, calls = vdfKillScript(func(c int) []byte {
		if c == 3 {
			return b
		}
		return a
	})
	n, p, q, err = VdfInsecureDevSetup(32, rnd)
	if err != nil || p.Int64() != av || q.Int64() != bv || n.Int64() != av*bv || *calls != 3 {
		t.Fatalf("redraw: %v %v %v %v, %d calls", n, p, q, err, *calls)
	}

	// p > q needs no redraw
	rnd, calls = vdfKillScript(func(c int) []byte {
		if c == 1 {
			return a
		}
		return b
	})
	n, p, q, err = VdfInsecureDevSetup(32, rnd)
	if err != nil || p.Int64() != av || q.Int64() != bv || *calls != 2 {
		t.Fatalf("p > q: %v %v %v %v, %d calls", n, p, q, err, *calls)
	}

	// the redraw itself fails
	rnd, calls = vdfKillScript(func(c int) []byte {
		if c <= 2 {
			return a
		}
		return comp
	})
	if n, _, _, err := VdfInsecureDevSetup(32, rnd); err == nil || n != nil || *calls != 50002 {
		t.Fatalf("failing redraw: %v, %v, %d calls", n, err, *calls)
	}

	// a composite candidate is never accepted
	rnd, _ = vdfKillScript(func(c int) []byte {
		switch {
		case c < 4:
			return comp
		case c == 4:
			return a
		}
		return b
	})
	if _, p, q, err := VdfInsecureDevSetup(32, rnd); err != nil || !p.ProbablyPrime(0) || !q.ProbablyPrime(0) {
		t.Fatalf("composite accepted: %v %v %v", p, q, err)
	}
}

// An action with no canonical encoding is refused, not turned into an input.
func TestVdfKillDeriveInputActionError(t *testing.T) {
	action := map[string]any{"v": math.NaN()}
	if _, err := VdfActionDigest(action); err == nil {
		t.Fatal("fixture broken: NaN has no canonical encoding")
	}
	if x, err := VdfDeriveTimelockInput(action, big.NewInt(5), []byte{1}); err == nil {
		t.Fatalf("an action without a digest gave x = %v", x)
	}
}
