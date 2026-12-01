package pca

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
)

func fnKillBackend(t *testing.T, b *FalconBackend) {
	t.Helper()
	t.Cleanup(ResetFalconBackend)
	if err := SetFalconBackend(b); err != nil {
		t.Fatal(err)
	}
}

func TestFnDsaDefaultBackendRefuses(t *testing.T) {
	ResetFalconBackend()
	be := GetFalconBackend()
	if _, err := be.Sign(nil, nil); !errors.Is(err, ErrFnDsaBackendMissing) {
		t.Errorf("sign: %v", err)
	}
	if _, _, err := be.Keygen(); !errors.Is(err, ErrFnDsaBackendMissing) {
		t.Errorf("keygen: %v", err)
	}
	if ok, err := be.Verify(nil, nil, nil); ok || !errors.Is(err, ErrFnDsaBackendMissing) {
		t.Errorf("verify: %v %v", ok, err)
	}
	if err := SetFalconBackend(&FalconBackend{}); err == nil || GetFalconBackend() != be {
		t.Errorf("a backend without Verify was installed: %v", err)
	}
	if err := SetFalconBackend(nil); err == nil || err.Error() != "SetFalconBackend: a backend needs a Verify function" {
		t.Errorf("nil backend: %v", err)
	}
}

func TestFnDsaSignGates(t *testing.T) {
	verifyOnly := func(_, _, _ []byte) (bool, error) { return false, nil }
	// an empty answer has the length of an unknown variant (0): only the variant check stops it
	fnKillBackend(t, &FalconBackend{Verify: verifyOnly, Sign: func(_, _ []byte) ([]byte, error) { return []byte{}, nil }})
	if sig, err := FnDsaSign("fn-dsa-9", []byte("sk"), []byte("m")); err == nil || sig != nil {
		t.Errorf("unknown variant: %x %v", sig, err)
	}
	fnKillBackend(t, &FalconBackend{Verify: verifyOnly})
	seed := bytes.Repeat([]byte{7}, 32)
	if sig, err := fnDsaSignSeeded("fn-dsa-512", []byte("sk"), []byte("m"), seed); err == nil || sig != nil || !strings.Contains(err.Error(), "no SignSeeded") {
		t.Errorf("seeded sign without SignSeeded: %x %v", sig, err)
	}
	boom := errors.New("sign boom")
	fnKillBackend(t, &FalconBackend{Verify: verifyOnly, Sign: func(_, _ []byte) ([]byte, error) { return make([]byte, FnDsa512SignatureBytes), boom }})
	if sig, err := FnDsaSign("fn-dsa-512", []byte("sk"), []byte("m")); !errors.Is(err, boom) || sig != nil {
		t.Errorf("a backend error with a full-length answer: %x %v", sig, err)
	}
}

func TestFnDsaKeyPairBounds(t *testing.T) {
	fnKillBackend(t, &FalconBackend{
		Verify: func(_, _, _ []byte) (bool, error) { return false, nil },
		KeygenSeeded: func(variant string, seed []byte) ([]byte, []byte, error) {
			return bytes.Repeat([]byte{1}, FnDsa1024PublicKeyBytes), []byte{5}, nil
		},
	})
	vk512, vk1024 := bytes.Repeat([]byte{1}, FnDsa512PublicKeyBytes), bytes.Repeat([]byte{1}, FnDsa1024PublicKeyBytes)
	if kp, err := NewFnDsaKeyPair("fn-dsa-512", vk512, []byte{9}, nil); err != nil || kp.prim != pqFnDsa512 {
		t.Errorf("one-byte secret key: %v", err)
	}
	if kp, err := NewFnDsaKeyPair("fn-dsa-1024", vk1024, []byte{9}, nil); err != nil || kp.prim != pqFnDsa1024 {
		t.Errorf("1024 primitive: %v", err)
	}
	if _, err := NewFnDsaKeyPair("fn-dsa-512", vk512, nil, nil); err == nil {
		t.Error("an empty secret key was accepted")
	}
	if _, err := NewFnDsaKeyPair("fn-dsa-512", vk512, []byte{9}, make([]byte, 16)); err == nil || err.Error() != "an FN-DSA sign seed is 32 bytes" {
		t.Errorf("a 16-byte sign seed: %v", err)
	}
	if _, err := NewFnDsaKeyPair("fn-dsa-512", vk512, []byte{9}, make([]byte, 32)); err != nil {
		t.Errorf("a 32-byte sign seed: %v", err)
	}
	for _, n := range []int{31, 33, 0} {
		if kp, err := FnDsaKeyPairFromSeed("fn-dsa-1024", make([]byte, n), nil); err == nil || kp != nil || err.Error() != "an FN-DSA keygen seed is 32 bytes" {
			t.Errorf("keygen seed of %d bytes: %v", n, err)
		}
	}
	kp, err := FnDsaKeyPairFromSeed("fn-dsa-1024", make([]byte, 32), nil)
	if err != nil || kp.Public != b64.EncodeToString(vk1024) {
		t.Errorf("keygen seed of 32 bytes: %v", err)
	}
}

func TestFnDsaKeyPairFromSeedFaults(t *testing.T) {
	fnKillBackend(t, &FalconBackend{Verify: func(_, _, _ []byte) (bool, error) { return false, nil }})
	if kp, err := FnDsaKeyPairFromSeed("fn-dsa-512", make([]byte, 32), nil); err == nil || kp != nil || !strings.Contains(err.Error(), "no KeygenSeeded") {
		t.Errorf("no KeygenSeeded: %v", err)
	}
	boom := errors.New("keygen boom")
	fnKillBackend(t, &FalconBackend{
		Verify:       func(_, _, _ []byte) (bool, error) { return false, nil },
		KeygenSeeded: func(string, []byte) ([]byte, []byte, error) { return bytes.Repeat([]byte{1}, FnDsa512PublicKeyBytes), []byte{5}, boom },
	})
	if kp, err := FnDsaKeyPairFromSeed("fn-dsa-512", make([]byte, 32), nil); !errors.Is(err, boom) || kp != nil {
		t.Errorf("a keygen error: %v", err)
	}
}

func TestFnDsaUTF8LikeATextEncoder(t *testing.T) {
	r := "\xEF\xBF\xBD"
	for in, want := range map[string]string{
		"\xED\xA0\x80":         r,
		"\xED\xA0\x80Z":        r + "Z",
		"\xED\xBF\xBF":         r,
		"\xED\xA0":             r + r,
		"\xED\xC0\x80":         r + r + r,
		"\xED\x9F\xBF":         "\xED\x9F\xBF",
		"\xED\xA0A":            r + r + "A",
		"\xC3\xA9\xA0\x80":     "\xC3\xA9" + r + r,
		"\xED\xA0\x80\xED\xB0\x80": r + r,
		"ab\xED\xA0\x80":       "ab" + r,
		"\xFF":                 r,
		"\xFFZ":                r + "Z",
		"\xFF\xFF":             r + r,
		"\xEF\xBF\xBD":         r,
		"caf\xC3\xA9":          "caf\xC3\xA9",
	} {
		if got := string(fnDsaUTF8(in)); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

func TestFnDsaLeafFaultsAndKeyLengths(t *testing.T) {
	bad := map[string]any{"x": math.NaN()}
	if msg, err := FnDsaLeafMessage(bad, "fn-dsa-512", "pk"); err == nil || msg != nil {
		t.Errorf("leaf message: %x %v", msg, err)
	}
	fnKillBackend(t, &FalconBackend{
		Verify: func(_, _, _ []byte) (bool, error) { return true, nil },
		Sign:   func(_, _ []byte) ([]byte, error) { return make([]byte, FnDsa512SignatureBytes), nil },
	})
	pk := bytes.Repeat([]byte{1}, FnDsa512PublicKeyBytes)
	leaf := map[string]any{"a": "b"}
	if out, err := SignPcaWithFndsa("fn-dsa-512", leaf, pk, []byte{9}, nil); err != nil || out["alg"] != "fn-dsa-512" {
		t.Errorf("a one-byte secret key: %v", err)
	}
	if out, err := SignPcaWithFndsa("fn-dsa-512", leaf, pk, nil, nil); err == nil || out != nil || !strings.Contains(err.Error(), "requires FN-DSA secret-key material") {
		t.Errorf("no secret key: %v", err)
	}
	if out, err := SignPcaWithFndsa("fn-dsa-512", bad, pk, []byte{9}, nil); err == nil || out != nil {
		t.Errorf("a bad leaf signed: %v", err)
	}
	if ok, err := VerifyPcaFndsa("fn-dsa-512", bad, "", b64.EncodeToString(pk), "", ""); ok || err == nil {
		t.Errorf("a bad leaf verified: %v %v", ok, err)
	}
}
