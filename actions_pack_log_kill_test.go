package pca

import (
	"crypto/ed25519"
	"testing"
)

func m5xPackLogKeys() (ed25519.PrivateKey, ed25519.PrivateKey) {
	return ed25519.NewKeyFromSeed(make([]byte, 32)), ed25519.NewKeyFromSeed(append(make([]byte, 31), 1))
}

// A log that cannot issue a receipt makes the append fail instead of returning a half-built entry.
func TestM5xAppendPackToLogRegisterError(t *testing.T) {
	reg, ts := m5xPackLogKeys()
	iss := "ts"
	svc := NewScittTransparencyService(ScittReceiptSigner{Alg: "NOPE", Key: ts, Issuer: &iss})
	pack := map[string]any{"ns": "a", "version": jsNumber(1), "root": "r", "prev": nil}
	e, err := ActionAppendPackToLog(pack, svc, "EdDSA", reg, "registry")
	if err == nil || e != nil {
		t.Fatalf("got %v %v", e, err)
	}
}

// A pack with no canonical statement never verifies, even when the statement and receipt are validly signed over an empty object.
func TestM5xVerifyPackLogEntryUnbuildablePack(t *testing.T) {
	reg, ts := m5xPackLogKeys()
	iss := "ts"
	svc := NewScittTransparencyService(ScittReceiptSigner{Alg: "EdDSA", Key: ts, Issuer: &iss})
	subj := "s"
	st, err := ScittSignStatement(map[string]any{}, ScittSignStatementOpts{Alg: "EdDSA", Key: reg, Issuer: "registry", Subject: &subj})
	if err != nil {
		t.Fatal(err)
	}
	r, err := svc.Register(st)
	if err != nil {
		t.Fatal(err)
	}
	root := r.Root
	if ActionVerifyPackLogEntry(map[string]any{}, st, r.Receipt, reg.Public(), ts.Public(), &root) {
		t.Fatal("a pack without ns/version/root/prev has no statement to match")
	}
}
