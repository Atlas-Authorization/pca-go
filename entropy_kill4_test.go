package pca

import (
	"bytes"
	"context"
	"errors"
	"math"
	"math/big"
	"testing"
)

func TestP1xEntropyJSSpaceRemainingMembers(t *testing.T) {
	for _, r := range []rune{0x2029, 0x205f, 0x202f, 0xa0, 0x3000, 0xfeff} {
		if !entropyIsJSSpace(r) {
			t.Errorf("U+%04X is whitespace", r)
		}
	}
	for _, r := range []rune{0x202a, 0x2060, 0x180e, 0x200b} {
		if entropyIsJSSpace(r) {
			t.Errorf("U+%04X is not whitespace", r)
		}
	}
}

func TestP1xEntropyPercentEncodeControlsAndSpace(t *testing.T) {
	if got := entropyPercentEncode("\x01 a", ""); got != "%01%20a" {
		t.Fatalf("got %q", got)
	}
	if got := entropyPercentEncode("~", ""); got != "~" {
		t.Fatalf("a printable character outside the set stays: %q", got)
	}
	if got := entropyPercentEncode("a b", " "); got != "a%20b" {
		t.Fatalf("got %q", got)
	}
}

func TestP1xEntropyParseQuerySkipsEmptyPartsAnywhere(t *testing.T) {
	got := entropyParseQuery("&a=1&&b=2")
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "b" || got[1].Value != "2" {
		t.Fatalf("got %v", got)
	}
}

func TestP1xEntropyFetchTransportAnswers(t *testing.T) {
	src := func(format string, resp *QrngResponse) *HttpQrngSource {
		return l2cEntropySource(t, format, func(context.Context, string, map[string]string, string) (*QrngResponse, error) { return resp, nil })
	}
	if _, err := src("hex", nil).Fetch(2); err == nil || err.Error() != "QRNG: fetch failed (unknown error)" {
		t.Fatalf("a nil answer: %v", err)
	}
	if _, err := src("hex", &QrngResponse{OK: true}).Fetch(2); err == nil || err.Error() != "QRNG: response has no text body" {
		t.Fatalf("no text reader: %v", err)
	}
	boom := errors.New("json boom")
	if _, err := src("anu-uint8", &QrngResponse{OK: true, JSON: func() (any, error) { return nil, boom }}).Fetch(2); err != boom {
		t.Fatalf("a body read error is returned as is: %v", err)
	}
}

func TestP1xEntropyProportionPMultiples(t *testing.T) {
	s1 := math.Sqrt(0.5)
	s2 := math.Sqrt(s1)
	s3 := math.Sqrt(s2)
	for h, want := range map[float64]float64{0.125: s3, 0.25: s2, 0.5: s1, 1: 0.5, 2: 0.25, 64: math.Ldexp(1, -64)} {
		got, err := entProportionP(h)
		if err != nil || got != want {
			t.Errorf("h=%v: %v %v want %v", h, got, err, want)
		}
	}
	for _, h := range []float64{0, 0.0625, 64.125, math.NaN(), math.Inf(1)} {
		if _, err := entProportionP(h); err == nil {
			t.Errorf("h=%v must be refused", h)
		}
	}
}

// p1xCutoff is 1 + CRITBINOM(w, p, 1 - 2^-20) by exact rational arithmetic, independent of the integer scaling in the source.
func p1xCutoff(p float64, w int) float64 {
	P := new(big.Rat).SetFloat64(p)
	Q := new(big.Rat).Sub(big.NewRat(1, 1), P)
	target := new(big.Rat).Sub(big.NewRat(1, 1), big.NewRat(1, 1<<20))
	term := new(big.Rat).SetInt64(1)
	for i := 0; i < w; i++ {
		term.Mul(term, Q)
	}
	cdf := new(big.Rat).Set(term)
	k := 0
	for cdf.Cmp(target) < 0 && k < w {
		term.Mul(term, big.NewRat(int64(w-k), int64(k+1)))
		term.Mul(term, P)
		term.Quo(term, Q)
		k++
		cdf.Add(cdf, term)
	}
	return float64(1 + k)
}

func TestP1xEntropyProportionCutoffMatchesExactBinomial(t *testing.T) {
	for _, c := range []struct {
		h float64
		w int
	}{{1, 20}, {1, 64}, {1.25, 64}, {0.5, 40}, {2.125, 100}, {4, 128}} {
		p, err := entProportionP(c.h)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ProportionCutoff(c.h, float64(c.w))
		if err != nil || got != p1xCutoff(p, c.w) {
			t.Errorf("h=%v w=%d: got %v %v want %v", c.h, c.w, got, err, p1xCutoff(p, c.w))
		}
	}
	// a cdf that lands exactly on 1 - 2^-20 is enough: p = 1/2, w = 20 has P[X <= 19] = 1 - 2^-20
	if got, err := ProportionCutoff(1, 20); err != nil || got != 20 {
		t.Fatalf("exact tail: %v %v", got, err)
	}
	if got, err := ProportionCutoff(1, 1); err == nil || got != 0 {
		t.Fatalf("a window of one: %v %v", got, err)
	}
}

func TestP1xSecureSeedLocalRandomErrorAndZeroization(t *testing.T) {
	boom := errors.New("rng boom")
	if _, err := SecureSeed(SecureSeedOptions{RandomBytes: func(n int) ([]byte, error) { return nil, boom }}); err != boom {
		t.Fatalf("the local generator error is returned as is: %v", err)
	}
	var kept []byte
	_, err := SecureSeed(SecureSeedOptions{RequireQuantum: true, RandomBytes: func(n int) ([]byte, error) {
		kept = bytes.Repeat([]byte{7}, n)
		return kept, nil
	}})
	var ee *EntropyError
	if !errors.As(err, &ee) || ee.Code != "quantum_required" {
		t.Fatalf("got %v", err)
	}
	if len(kept) == 0 || !bytes.Equal(kept, make([]byte, len(kept))) {
		t.Fatalf("the local bytes are zeroed when the seed is refused: %x", kept)
	}
}

func TestP1xEntropyMixLocalLengthAbove2Pow24(t *testing.T) {
	local, quantum := bytes.Repeat([]byte{1}, 1<<24), bytes.Repeat([]byte{2}, 16)
	got, err := MixEntropy(local, quantum, MixOptions{Length: 32})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, l2cMixExpect(t, local, quantum, 32)) {
		t.Fatal("a 16 MiB local input differs from the specified construction")
	}
	small := bytes.Repeat([]byte{1}, 1<<15)
	got, err = MixEntropy(small, quantum, MixOptions{Length: 32})
	if err != nil || !bytes.Equal(got, l2cMixExpect(t, small, quantum, 32)) {
		t.Fatalf("a 32 KiB local input differs from the specified construction: %v", err)
	}
}
