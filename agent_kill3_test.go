package pca

import (
	"bytes"
	"testing"
)

func TestM1xGeneratePqKeyPairFnDsaSeedIs32Bytes(t *testing.T) {
	var got int
	fnKillBackend(t, &FalconBackend{
		Verify: func(_, _, _ []byte) (bool, error) { return false, nil },
		KeygenSeeded: func(variant string, seed []byte) ([]byte, []byte, error) {
			got = len(seed)
			return bytes.Repeat([]byte{1}, FnDsa512PublicKeyBytes), []byte{5}, nil
		},
	})
	kp, err := GeneratePqKeyPair("FN-DSA-512")
	if err != nil || kp == nil {
		t.Fatalf("generate: %v", err)
	}
	if got != 32 {
		t.Fatalf("keygen seed length %d, want 32", got)
	}
}
