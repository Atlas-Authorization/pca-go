package pca

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestP2xPqKeySizeConstants(t *testing.T) {
	if FnDsa1024SecretKeyBytes != 2369 || FnDsaSeedBytes != 32 || LessSeedBytes != 32 {
		t.Fatalf("%d %d %d", FnDsa1024SecretKeyBytes, FnDsaSeedBytes, LessSeedBytes)
	}
}

func TestP2xFnDsaKeygenBackendErrorIsReturned(t *testing.T) {
	prev := GetFalconBackend()
	defer SetFalconBackend(prev)
	boom := errors.New("backend keygen failed")
	be := &FalconBackend{
		Verify:       func(_, _, _ []byte) (bool, error) { return false, nil },
		KeygenSeeded: func(string, []byte) ([]byte, []byte, error) { return []byte("vk"), []byte("sk"), boom },
	}
	if err := SetFalconBackend(be); err != nil {
		t.Fatal(err)
	}
	kp, err := FnDsa512Keygen(fill(32, 1))
	if err != boom || kp.VerifyingKey != nil || kp.SigningKey != nil {
		t.Fatalf("%+v %v", kp, err)
	}
}

func TestP2xFnDsaSignGuards(t *testing.T) {
	prev := GetFalconBackend()
	defer SetFalconBackend(prev)
	ResetFalconBackend()
	if sig, err := FnDsa512Sign([]byte("sk"), []byte("m"), fill(32, 1)); err != ErrFnDsaBackendMissing || sig != nil {
		t.Fatalf("no backend: %v %v", sig, err)
	}
	var gotSeed []byte
	be := &FalconBackend{
		Verify: func(_, _, _ []byte) (bool, error) { return false, nil },
		SignSeeded: func(sk, msg, seed []byte) ([]byte, error) {
			gotSeed = seed
			return []byte("sg"), nil
		},
	}
	if err := SetFalconBackend(be); err != nil {
		t.Fatal(err)
	}
	if sig, err := FnDsa1024Sign([]byte("sk"), []byte("m"), fill(31, 1)); err == nil || err.Error() != "fnDsaSign: seed must be 32 bytes" || sig != nil {
		t.Fatalf("short seed: %v %v", sig, err)
	}
	if sig, err := FnDsa1024Sign([]byte("sk"), []byte("m"), fill(33, 1)); err == nil || sig != nil {
		t.Fatalf("long seed: %v %v", sig, err)
	}
	sig, err := FnDsa1024Sign([]byte("sk"), []byte("m"), fill(32, 4))
	if err != nil || string(sig) != "sg" || !bytes.Equal(gotSeed, fill(32, 4)) {
		t.Fatalf("valid seed: %q %v", sig, err)
	}
}

func TestP2xLessBackendStatusAgreesWithActive(t *testing.T) {
	st := GetLessBackendStatus()
	if IsLessBackendActive() != (lessCat1Verify != nil) || st.Available != IsLessBackendActive() || (st.Reason == "") != st.Available {
		t.Fatalf("%v %+v", IsLessBackendActive(), st)
	}
	if !IsLessBackendActive() && LessCat1Verify(make([]byte, 8), []byte("m"), make([]byte, 8)) {
		t.Fatal("LESS verified without a backend")
	}
}

func TestP2xCompositeVerifyShortSignatureAndLongContext(t *testing.T) {
	seed := fill(32, 5)
	ed, _ := KeyPairFromSeedB64u(b64.EncodeToString(seed))
	ml, err := MlDsa65Keygen(fill(32, 6))
	if err != nil {
		t.Fatal(err)
	}
	edPub, _ := DecodeB64uStrict(ed.Public, 32)
	if CompositeVerify(edPub, ml.PublicKey, []byte("m"), make([]byte, 10), nil) {
		t.Fatal("a short signature verified")
	}
	// halves signed over the empty message must not verify when the context is too long (the representative is refused, not skipped)
	mlSig, err := MlDsa65Sign(ml.SecretKey, nil)
	if err != nil {
		t.Fatalf("MlDsa65Sign over nil: %v", err)
	}
	sig := append(mlSig, ed25519.Sign(ed25519.NewKeyFromSeed(seed), nil)...)
	if CompositeVerify(edPub, ml.PublicKey, []byte("m"), sig, fill(256, 1)) {
		t.Fatal("an oversize context verified")
	}
}
