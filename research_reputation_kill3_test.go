package pca

import "testing"

// A quote whose signature is valid but whose premium, coverage or declined flag differs from the recomputed price is refused.
func TestM6xVerifyCoverageQuotePriceMismatch(t *testing.T) {
	uw, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	q, err := IssueCoverageQuote(map[string]any{"subject": "s", "score": 0.9}, 1000, uw, 10, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := VerifyCoverageQuote(q, uw.Public, 20); v["ok"] != true {
		t.Fatalf("an honest quote verifies: %v", v)
	}
	resign := func(key string, val any) map[string]any {
		claim := map[string]any{}
		for k, v := range q {
			if k != "sig" {
				claim[k] = v
			}
		}
		claim[key] = val
		msg, err := reputationQuoteMessage(claim)
		if err != nil {
			t.Fatal(err)
		}
		claim["sig"] = B64u(uw.Sign(msg))
		return claim
	}
	for name, tampered := range map[string]map[string]any{
		"premium":  resign("premium", rsN(jsF(q["premium"])+1)),
		"coverage": resign("coverage", rsN(jsF(q["coverage"])+1)),
		"declined": resign("declined", true),
	} {
		if v := VerifyCoverageQuote(tampered, uw.Public, 20); v["ok"] != false || v["reason"] != "price-mismatch" {
			t.Errorf("%s: %v", name, v)
		}
	}
}
