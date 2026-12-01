package pca

import "testing"

func TestExplainChainNonStringExpectedRootIssuerNeverMatches(t *testing.T) {
	cap := map[string]any{"id": "c0", "issuer": "iss", "holder": "h", "body_digest": "d", "sig": "s", "caveats": []any{}}
	e, err := ExplainChain([]any{cap}, map[string]any{"verify": true, "expectedRootIssuer": float64(5)})
	if err != nil {
		t.Fatal(err)
	}
	v := e["verification"].(map[string]any)
	if v["ok"] != false || v["reason"] != "hop 0: root issuer is not the expected principal" {
		t.Fatalf("a non-string pin must be compared as a pin: %v", v)
	}
}
