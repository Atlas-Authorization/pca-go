package fndsakit

import (
	"bytes"
	"strings"
	"testing"
)

func killSeed(b byte) []byte { return bytes.Repeat([]byte{b}, SeedBytes) }

func TestKeygenSignRefusalsKill(t *testing.T) {
	if _, _, err := Keygen("nope", killSeed(1)); err == nil || err.Error() != `fndsakit: unknown FN-DSA variant "nope"` {
		t.Fatal(err)
	}
	for _, n := range []int{0, SeedBytes - 1, SeedBytes + 1} {
		if _, _, err := Keygen("fn-dsa-512", make([]byte, n)); err == nil || err.Error() != "fndsakit: keygen seed must be 32 bytes" {
			t.Fatalf("seed %d: %v", n, err)
		}
	}
	sk, vk, err := Keygen("fn-dsa-512", killSeed(7))
	if err != nil || len(sk) != 1345 || len(vk) != 897 {
		t.Fatal(len(sk), len(vk), err)
	}
	sk2, vk2, _ := Keygen("fn-dsa-1024", killSeed(7))
	if len(sk2) != 2369 || len(vk2) != 1793 {
		t.Fatal(len(sk2), len(vk2))
	}

	if _, err := Sign("nope", sk, nil, nil); err == nil || !strings.Contains(err.Error(), "unknown FN-DSA variant") {
		t.Fatal(err)
	}
	if _, err := Sign("fn-dsa-512", sk[:len(sk)-1], nil, nil); err == nil || err.Error() != "fndsakit: fn-dsa-512 secret key must be 1345 bytes" {
		t.Fatal(err)
	}
	if _, err := Sign("fn-dsa-512", append(append([]byte(nil), sk...), 0), nil, nil); err == nil {
		t.Fatal("long sk accepted")
	}
	if _, err := Sign("fn-dsa-512", sk, make([]byte, MessageCap+1), killSeed(1)); err == nil || err.Error() != "fndsakit: message over the 8192-byte cap" {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{{}, make([]byte, SeedBytes-1), make([]byte, SeedBytes+1)} {
		if _, err := Sign("fn-dsa-512", sk, []byte("m"), bad); err == nil || err.Error() != "fndsakit: sign seed must be 32 bytes" {
			t.Fatalf("seed len %d: %v", len(bad), err)
		}
	}
	full := make([]byte, MessageCap)
	sig, err := Sign("fn-dsa-512", sk, full, killSeed(2))
	if err != nil || len(sig) != 666 {
		t.Fatal(len(sig), err)
	}
	if ok, err := Verify("fn-dsa-512", vk, full, sig); !ok || err != nil {
		t.Fatal("cap-length message does not verify", ok, err)
	}
	// deterministic with a seed, fresh with nil
	again, _ := Sign("fn-dsa-512", sk, full, killSeed(2))
	if !bytes.Equal(sig, again) {
		t.Fatal("seeded signing is not deterministic")
	}
	r1, err := Sign("fn-dsa-512", sk, []byte("m"), nil)
	r2, _ := Sign("fn-dsa-512", sk, []byte("m"), nil)
	if err != nil || bytes.Equal(r1, r2) {
		t.Fatal("nil seed must draw fresh randomness", err)
	}
}

func TestVerifyRefusalsKill(t *testing.T) {
	sk, vk, _ := Keygen("fn-dsa-512", killSeed(3))
	sig, _ := Sign("fn-dsa-512", sk, []byte("m"), killSeed(4))
	if ok, err := Verify("fn-dsa-512", vk, []byte("m"), sig); !ok || err != nil {
		t.Fatal(ok, err)
	}
	cases := []struct {
		name         string
		v            string
		vk, msg, sig []byte
	}{
		{"variant", "nope", vk, []byte("m"), sig},
		{"vk short", "fn-dsa-512", vk[:len(vk)-1], []byte("m"), sig},
		{"vk long", "fn-dsa-512", append(append([]byte(nil), vk...), 0), []byte("m"), sig},
		{"sig short", "fn-dsa-512", vk, []byte("m"), sig[:len(sig)-1]},
		{"sig long", "fn-dsa-512", vk, []byte("m"), append(append([]byte(nil), sig...), 0)},
		{"msg over cap", "fn-dsa-512", vk, make([]byte, MessageCap+1), sig},
		{"other message", "fn-dsa-512", vk, []byte("x"), sig},
		{"wrong variant keys", "fn-dsa-1024", vk, []byte("m"), sig},
	}
	for _, c := range cases {
		if ok, err := Verify(c.v, c.vk, c.msg, c.sig); ok || err != nil {
			t.Errorf("%s: want a clean false, got %v %v", c.name, ok, err)
		}
	}
}

func TestVariantLookupAndBackendKill(t *testing.T) {
	if v, ok := variantByVk(897); !ok || v != "fn-dsa-512" {
		t.Fatal(v, ok)
	}
	if v, ok := variantByVk(1793); !ok || v != "fn-dsa-1024" {
		t.Fatal(v, ok)
	}
	if v, ok := variantBySk(1345); !ok || v != "fn-dsa-512" {
		t.Fatal(v, ok)
	}
	if v, ok := variantBySk(2369); !ok || v != "fn-dsa-1024" {
		t.Fatal(v, ok)
	}
	for _, n := range []int{0, 666, 896, 1344} {
		if v, ok := variantByVk(n); ok || v != "" {
			t.Fatalf("vk %d: %q %v", n, v, ok)
		}
		if v, ok := variantBySk(n); ok || v != "" {
			t.Fatalf("sk %d: %q %v", n, v, ok)
		}
	}

	b := NewBackend()
	vk, sk, err := b.Keygen()
	if err != nil || len(sk) != 1345 || len(vk) != 897 {
		t.Fatal("backend keygen returns (pk, sk)", len(sk), len(vk), err)
	}
	vk1, sk1, err := b.KeygenSeeded("fn-dsa-1024", killSeed(9))
	if err != nil || len(vk1) != 1793 || len(sk1) != 2369 {
		t.Fatal("seeded keygen returns (vk, sk)", len(vk1), len(sk1), err)
	}
	if _, _, err := b.KeygenSeeded("nope", killSeed(9)); err == nil {
		t.Fatal("bad variant")
	}
	sig, err := b.Sign(sk, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := b.Verify(vk, []byte("m"), sig); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := b.Verify(vk[:10], []byte("m"), sig); ok || err != nil {
		t.Fatal("unknown pk length", ok, err)
	}
	if _, err := b.Sign(sk[:10], []byte("m")); err == nil || err.Error() != "fndsakit: unrecognised FN-DSA secret-key length" {
		t.Fatal(err)
	}
	if _, err := b.SignSeeded(sk[:10], []byte("m"), killSeed(1)); err == nil || err.Error() != "fndsakit: unrecognised FN-DSA secret-key length" {
		t.Fatal(err)
	}
	s1, err := b.SignSeeded(sk1, []byte("m"), killSeed(1))
	s2, _ := b.SignSeeded(sk1, []byte("m"), killSeed(1))
	if err != nil || len(s1) != 1280 || !bytes.Equal(s1, s2) {
		t.Fatal(len(s1), err)
	}
	if ok, _ := b.Verify(vk1, []byte("m"), s1); !ok {
		t.Fatal("1024 signature does not verify")
	}
}
