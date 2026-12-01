package pca

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func TestP1xFnDsaSignRefusesAnUnknownAlgByName(t *testing.T) {
	out, err := SignPcaWithFndsa("bogus-alg", map[string]any{"a": "b"}, nil, []byte{9}, nil)
	if err == nil || out != nil || err.Error() != `signPcaWithFndsa: unknown FN-DSA alg "bogus-alg"` {
		t.Fatalf("%v %v", out, err)
	}
}

func TestP1xVerifyPcaFndsaBadPublicKeyIsRefusedBeforeTheLeaf(t *testing.T) {
	bad := map[string]any{"x": math.NaN()}
	ok, err := VerifyPcaFndsa("fn-dsa-512", bad, "", "not-a-key", "", "")
	if ok || err != nil {
		t.Fatalf("a malformed public key is a plain refusal: %v %v", ok, err)
	}
}

func TestP1xFnDsaKeyPairsNeedARegisteredBackend(t *testing.T) {
	ResetFalconBackend()
	t.Cleanup(ResetFalconBackend)
	vk := bytes.Repeat([]byte{1}, FnDsa512PublicKeyBytes)
	if kp, err := NewFnDsaKeyPair("fn-dsa-512", vk, []byte{9}, nil); !errors.Is(err, ErrUnsupportedSigner) || kp != nil {
		t.Fatalf("NewFnDsaKeyPair without a backend: %v", err)
	}
	if kp, err := FnDsaKeyPairFromSeed("fn-dsa-512", make([]byte, 32), nil); !errors.Is(err, ErrUnsupportedSigner) || kp != nil {
		t.Fatalf("FnDsaKeyPairFromSeed without a backend: %v", err)
	}
	fnKillBackend(t, &FalconBackend{
		Verify:       func(_, _, _ []byte) (bool, error) { return false, nil },
		KeygenSeeded: func(string, []byte) ([]byte, []byte, error) { return vk, []byte{5}, nil },
	})
	if kp, err := FnDsaKeyPairFromSeed("fn-dsa-9", make([]byte, 32), nil); !errors.Is(err, ErrUnsupportedSigner) || kp != nil {
		t.Fatalf("an unknown variant: %v", err)
	}
}

// The key pair keeps its own copy of the secret key: changing the caller's slice later must not change what is signed.
func TestP1xFnDsaKeyPairCopiesTheSecretKey(t *testing.T) {
	var seen []byte
	fnKillBackend(t, &FalconBackend{
		Verify: func(_, _, _ []byte) (bool, error) { return true, nil },
		Sign: func(sk, _ []byte) ([]byte, error) {
			seen = append([]byte(nil), sk...)
			return make([]byte, FnDsa512SignatureBytes), nil
		},
	})
	vk := bytes.Repeat([]byte{1}, FnDsa512PublicKeyBytes)
	sk := []byte{1, 2, 3}
	kp, err := NewFnDsaKeyPair("fn-dsa-512", vk, sk, nil)
	if err != nil {
		t.Fatal(err)
	}
	sk[0] = 0xFF
	if _, err := kp.sign([]byte("m")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seen, []byte{1, 2, 3}) {
		t.Fatalf("the backend saw %x", seen)
	}
}
