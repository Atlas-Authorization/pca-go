package pca

import "testing"

func TestN3xWireConstants(t *testing.T) {
	if OprfElementBytes != 32 {
		t.Fatalf("OprfElementBytes %d", OprfElementBytes)
	}
	if ActionMaxAuthorBytes != 1048576 || ActionMaxRuleApprovers != 16 || ActionMaxRuleCurrencies != 32 ||
		ActionMaxRuleExamples != 32 || ActionMaxRuleList != 64 {
		t.Fatal("action limits")
	}
	if IntentCpTolerance != 1.0/17592186044416.0 {
		t.Fatalf("IntentCpTolerance %v", IntentCpTolerance)
	}
}
