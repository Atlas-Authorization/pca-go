package lweotkit

import (
	"bytes"
	"testing"
)

func latWantErr(t *testing.T, what string, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Errorf("%s: got %v, want %q", what, err, want)
	}
}

func TestLatticeKillLengthRefusals(t *testing.T) {
	seed := make([]byte, SymBytes)
	_, _, err := KPKEKeygen(seed[:31])
	latWantErr(t, "keygen", err, "lattice: seed must be exactly 32 bytes")
	_, _, err = KPKEKeygenFips203(append(seed, 0))
	latWantErr(t, "keygen fips203", err, "lattice: seed must be exactly 32 bytes")

	pk, sk, err := KPKEKeygen(seed)
	if err != nil {
		t.Fatal(err)
	}
	msg, coins := make([]byte, SymBytes), make([]byte, SymBytes)
	_, err = KPKEEnc(pk[:PKBytes-1], msg, coins)
	latWantErr(t, "enc pk", err, "lattice: public key must be exactly 1184 bytes")
	_, err = KPKEEnc(pk, msg[:1], coins)
	latWantErr(t, "enc msg", err, "lattice: message must be exactly 32 bytes")
	_, err = KPKEEnc(pk, msg, nil)
	latWantErr(t, "enc coins", err, "lattice: coins must be exactly 32 bytes")

	ct, err := KPKEEnc(pk, msg, coins)
	if err != nil {
		t.Fatal(err)
	}
	_, err = KPKEDec(sk[:SKBytes-1], ct)
	latWantErr(t, "dec sk", err, "lattice: secret key must be exactly 1152 bytes")
	_, err = KPKEDec(sk, ct[:CTBytes-1])
	latWantErr(t, "dec ct", err, "lattice: ciphertext must be exactly 1088 bytes")
	if got, err := KPKEDec(sk, ct); err != nil || !bytes.Equal(got, msg) {
		t.Errorf("round trip: %v", err)
	}

	v := make([]byte, TVecBytes)
	for _, f := range []func(a, b []byte) ([]byte, error){RingAdd, RingSub} {
		_, err = f(v[:10], v)
		latWantErr(t, "ring a", err, "lattice: a must be exactly 1152 bytes")
		_, err = f(v, nil)
		latWantErr(t, "ring b", err, "lattice: b must be exactly 1152 bytes")
	}

	_, err = HashToRing(make([]byte, HashinCap+1))
	latWantErr(t, "hash cap", err, "lattice: hash input must be at most 4096 bytes")
	if out, err := HashToRing(make([]byte, HashinCap)); err != nil || len(out) != TVecBytes {
		t.Errorf("a full-size input: %v", err)
	}
}
