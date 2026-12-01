package pca

import "testing"

// An unsupported signing algorithm surfaces the signer's own error, not a downstream registration failure.
func TestP4xAppendPackToLogSignError(t *testing.T) {
	reg, ts := m5xPackLogKeys()
	iss := "ts"
	svc := NewScittTransparencyService(ScittReceiptSigner{Alg: "EdDSA", Key: ts, Issuer: &iss})
	pack := map[string]any{"ns": "a", "version": jsNumber(1), "root": "r", "prev": nil}
	payload, err := ActionPackStatementPayload(pack)
	if err != nil {
		t.Fatal(err)
	}
	subject := "a@1"
	ct := ActionPackStatementContentType
	_, want := ScittSignStatement(payload, ScittSignStatementOpts{Alg: "NOPE", Key: reg, Issuer: "registry", Subject: &subject, ContentType: &ct})
	if want == nil {
		t.Fatal("precondition: NOPE must be rejected by the signer")
	}
	e, err := ActionAppendPackToLog(pack, svc, "NOPE", reg, "registry")
	if err == nil || e != nil || err.Error() != want.Error() {
		t.Fatalf("got %v %v; want error %v", e, err, want)
	}
}
