//go:build less && cgo

package pca

import (
	"bytes"
	"testing"
)

// Two seeds that differ only in byte 0; the byte after each (beyond the 32) is the same, so a keygen that reads the seed one
// byte late sees identical input for both.
func TestM1xLessKeygenReadsSeedFromByteZero(t *testing.T) {
	a, b := make([]byte, 33), make([]byte, 33)
	for i := 1; i < 33; i++ {
		a[i], b[i] = byte(i*7+1), byte(i*7+1)
	}
	a[0], b[0] = 1, 2
	pkA, _, err := LessCat1Keygen(a[:32])
	if err != nil {
		t.Fatal(err)
	}
	pkB, _, err := LessCat1Keygen(b[:32])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pkA, pkB) {
		t.Fatal("seeds differing in byte 0 must give different public keys")
	}
}

func TestM1xLessSeamWipeResetClearsCounters(t *testing.T) {
	defer lessSeamReset()
	pk, sk := make([]byte, lessPublicKeyBytes), make([]byte, LessCat1SecretKeyBytes)
	lessSeamAllocator(0)
	seed := lessSeedOf(17, 40)
	if !lessCat1KeygenRaw(lessPtr(pk), uint64(len(pk)), lessPtr(sk), uint64(len(sk)), lessPtr(seed), 32) {
		t.Fatal("keygen refused")
	}
	if freed, _ := lessSeamWipe(); freed == 0 {
		t.Fatal("setup: the seam must have counted a freed secret key")
	}
	lessSeamWipeReset()
	if freed, dirty := lessSeamWipe(); freed != 0 || dirty {
		t.Fatalf("the reset must clear both counters: %d %v", freed, dirty)
	}
}
