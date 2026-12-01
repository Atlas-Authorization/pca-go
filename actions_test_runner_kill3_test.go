package pca

import "testing"

// A def whose effective escalation tier is 3 is allowed under a matching selector only when the selector pre-authorises tier 3.
func TestM4xDecideExampleMatchingSelectorPreauthorisesTierThree(t *testing.T) {
	d := killTrPay(t)
	d["traits"] = []any{"credential_access"}
	params := `{"p":{"customer":"cus_12345678","amount":100,"idempotency_key":"k_1"}}`
	allow := `{"u":{"allow":{"verb":"acme.pay.send","caveats":["amount_cap","count_cap","window"],"context":["idempotency","fresh_revocation"]}}}`
	r := killTrExampleOf(t, d, params, allow)
	if r["got"] != "allow" || r["why"] != "floor satisfied" {
		t.Fatalf("tier 3 is covered by a matching grant: %v", r)
	}
	r = killTrExampleOf(t, d, params, "")
	if r["got"] != "escalate" {
		t.Fatalf("with no grant nothing is pre-authorised: %v", r)
	}
}
