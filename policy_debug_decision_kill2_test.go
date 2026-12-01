package pca

import "testing"

// policy_debug_decision.go ExplainPolicyDecision: an age given as null is the same as no age (it is derived from the last human touch).
func TestN1xExplainPolicyDecisionNullAgeIsDerived(t *testing.T) {
	derived := 0
	baseEachOrdered(t, "ref-decide-java.json.gz", func(c *baseCase) {
		base := map[string]any{}
		for k, v := range vecObj(c.Args[0]) {
			base[k] = v
		}
		base["ageHorizonMs"] = jsNumber(1e13)
		riskWith := func(ageNull bool) map[string]any {
			r := map[string]any{}
			for k, v := range vecObj(base["risk"]) {
				if k != "age" {
					r[k] = v
				}
			}
			if ageNull {
				r["age"] = nil
			}
			return r
		}
		absent, null := map[string]any{}, map[string]any{}
		for k, v := range base {
			absent[k], null[k] = v, v
		}
		absent["risk"], null["risk"] = riskWith(false), riskWith(true)
		a, n := ExplainPolicyDecision(absent), ExplainPolicyDecision(null)
		if !a.EnvelopeValid {
			return
		}
		if a.Risk.Inputs.Age != n.Risk.Inputs.Age {
			t.Fatalf("%s: absent age %v, null age %v", c.Name, a.Risk.Inputs.Age, n.Risk.Inputs.Age)
		}
		if a.Risk.Inputs.Age != 1 {
			derived++
		}
	})
	if derived == 0 {
		t.Fatal("no case derived an age below the worst case")
	}
}

// policy_debug_decision.go pdText: a non-number is printed as its own text.
func TestN1xPdTextNonNumber(t *testing.T) {
	if got := pdText("abc"); got != "abc" {
		t.Errorf("string: %q", got)
	}
	if got := pdText(2.5); got != "2.5" {
		t.Errorf("number: %q", got)
	}
}
