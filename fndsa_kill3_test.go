package pca

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestK3xFnDsaSignRefusesAnEmptySecretKey(t *testing.T) {
	fnKillBackend(t, &FalconBackend{
		Verify: func(_, _, _ []byte) (bool, error) { return false, nil },
		Sign:   func(_, _ []byte) ([]byte, error) { return make([]byte, FnDsa512SignatureBytes), nil },
	})
	if sig, err := FnDsaSign("fn-dsa-512", []byte{}, []byte("m")); err == nil || sig != nil || !strings.Contains(err.Error(), "non-empty") {
		t.Fatalf("empty secret key: %x %v", sig, err)
	}
	if sig, err := FnDsaSign("fn-dsa-512", []byte{1}, []byte("m")); err != nil || len(sig) != FnDsa512SignatureBytes {
		t.Fatalf("one-byte secret key: %v", err)
	}
}

// A hybrid whose Ed25519 half is the wrong size is refused before the backend is consulted, so a backend failure is not reached.
func TestK3xHybridBadEdSignatureNeverReachesTheBackend(t *testing.T) {
	boom := errors.New("backend boom")
	calls := 0
	fnKillBackend(t, &FalconBackend{Verify: func(_, _, _ []byte) (bool, error) { calls++; return false, boom }})
	suite, ok := ResolveFnDsaAlg("hybrid-ed25519-fn-dsa-512")
	if !ok {
		t.Fatal("suite")
	}
	pk := b64.EncodeToString(bytes.Repeat([]byte{1}, suite.PqPkBytes))
	pqSig := b64.EncodeToString(make([]byte, suite.PqSigBytes))
	got, err := VerifyPcaFndsa("hybrid-ed25519-fn-dsa-512", map[string]any{"a": "b"}, "", pk, "", pqSig)
	if got || err != nil || calls != 0 {
		t.Fatalf("got %v %v after %d backend calls", got, err, calls)
	}
}
