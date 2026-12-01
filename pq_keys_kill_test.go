package pca

import (
	"bytes"
	"crypto/sha512"
	"testing"
)

func TestL6LessSignatureStepIsSixteen(t *testing.T) {
	if LessCat1SignatureStepBytes != 16 {
		t.Fatalf("step %d", LessCat1SignatureStepBytes)
	}
}

func TestL6SuitePqPublicKeySelection(t *testing.T) {
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", fill(32, 6))
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := SuitePqPublicKey(&SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq}); !ok || got != pq.Public {
		t.Fatalf("matching pair: %q %v", got, ok)
	}
	// ed25519 never has a pq_pk, even when a key pair is attached (its zero primitive would otherwise match)
	if got, ok := SuitePqPublicKey(&SuiteOpts{Alg: "ed25519", Pq: &PqKeyPair{Public: "zzz"}}); ok || got != "" {
		t.Fatalf("ed25519: %q %v", got, ok)
	}
	if got, ok := SuitePqPublicKey(&SuiteOpts{Alg: "no-such-suite", Pq: pq}); ok || got != "" {
		t.Fatalf("unknown suite: %q %v", got, ok)
	}
	if got, ok := SuitePqPublicKey(&SuiteOpts{Alg: "ml-dsa-87"}); ok || got != "" {
		t.Fatalf("no key pair: %q %v", got, ok)
	}
	if got, ok := SuitePqPublicKey(&SuiteOpts{Alg: "ml-dsa-87", Pq: pq}); ok || got != "" {
		t.Fatalf("mismatching key pair: %q %v", got, ok)
	}
}

func TestL6CompositeRepresentativeLayout(t *testing.T) {
	msg := []byte("message")
	h := sha512.Sum512(msg)
	for _, ctx := range [][]byte{nil, []byte("ctx"), fill(255, 7)} {
		want := append([]byte(CompositePrefix+CompositeLabel), byte(len(ctx)))
		want = append(want, ctx...)
		want = append(want, h[:]...)
		got, err := CompositeRepresentative(msg, ctx)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("ctx len %d: %v", len(ctx), err)
		}
	}
	if _, err := CompositeRepresentative(msg, fill(256, 7)); err == nil || err.Error() != "compositeRepresentative: ctx exceeds 255 bytes" {
		t.Fatalf("256: %v", err)
	}
}

func TestL6CompositeSignAndVerifyRefuseBadLengths(t *testing.T) {
	ed, _ := KeyPairFromSeedB64u(b64.EncodeToString(fill(32, 5)))
	ml, _ := MlDsa65Keygen(fill(32, 6))
	msg := []byte("message")
	if _, err := CompositeSign(ed.Seed()[:31], ml.SecretKey, msg, nil); err == nil || err.Error() != "compositeSign: ed25519Seed must be 32 bytes" {
		t.Fatalf("short seed: %v", err)
	}
	sig, err := CompositeSign(ed.Seed(), ml.SecretKey, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _ := DecodeB64uStrict(ed.Public, 32)
	if !CompositeVerify(edPub, ml.PublicKey, msg, sig, nil) {
		t.Fatal("valid composite")
	}
	// the ML-DSA half verifies, so only the key length check keeps the Ed25519 verify from panicking
	if CompositeVerify(edPub[:31], ml.PublicKey, msg, sig, nil) {
		t.Fatal("short ed25519 key")
	}
	if CompositeVerify(append(append([]byte(nil), edPub...), 0), ml.PublicKey, msg, sig, nil) {
		t.Fatal("long ed25519 key")
	}
}

func TestL6FnDsaKeygenBackendGate(t *testing.T) {
	prev := GetFalconBackend()
	defer SetFalconBackend(prev)
	ResetFalconBackend()
	if _, err := FnDsa512Keygen(fill(32, 1)); err != ErrFnDsaBackendMissing {
		t.Fatalf("no backend: %v", err)
	}
	var gotVariant string
	var gotSeed []byte
	be := &FalconBackend{Verify: func(_, _, _ []byte) (bool, error) { return false, nil }}
	if err := SetFalconBackend(be); err != nil {
		t.Fatal(err)
	}
	if _, err := FnDsa512Keygen(fill(32, 1)); err == nil || err.Error() != "FN-DSA backend cannot derive keys from a seed (no KeygenSeeded)" {
		t.Fatalf("no KeygenSeeded: %v", err)
	}
	be.KeygenSeeded = func(variant string, seed []byte) ([]byte, []byte, error) {
		gotVariant, gotSeed = variant, seed
		return []byte("vk"), []byte("sk"), nil
	}
	kp, err := FnDsa1024Keygen(fill(32, 3))
	if err != nil || string(kp.VerifyingKey) != "vk" || string(kp.SigningKey) != "sk" || gotVariant != "fn-dsa-1024" || !bytes.Equal(gotSeed, fill(32, 3)) {
		t.Fatalf("keygen: %+v %v variant=%q", kp, err, gotVariant)
	}
	if _, err := FnDsa512Keygen(fill(31, 3)); err == nil || err.Error() != "fnDsaKeygen: seed must be 32 bytes" {
		t.Fatalf("short seed: %v", err)
	}
}
