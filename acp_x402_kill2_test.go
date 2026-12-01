package pca

import "testing"

func TestM1xReadPaymentSignatureRepeatedHeader(t *testing.T) {
	const more = "x402: PAYMENT-SIGNATURE is given more than once"
	r := AcpReadPaymentSignature(map[string]any{"Payment-Signature": "A", "payment-signature": "B"})
	if r["ok"] != false || r["reason"] != more || r["status"] != AcpX402HTTPStatus["malformed"] {
		t.Fatalf("differing values: %v", r)
	}
	r = AcpReadPaymentSignature(map[string]any{"Payment-Signature": "A", "payment-signature": []any{"A", "B"}})
	if reason, _ := r["reason"].(string); reason == more {
		t.Fatalf("an identical first value is not a duplicate: %v", r)
	}
}
