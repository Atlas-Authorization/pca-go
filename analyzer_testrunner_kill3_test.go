package pca

import (
	"strings"
	"testing"
)

func TestM2xVerifyPolicyTestsChecksTheDocumentKind(t *testing.T) {
	kp := killFixKey("m2x-policy-tests")
	good := anlSignPolicyTests(map[string]any{"kind": anlPolicyTestsKind, "policy_digest": "d"}, kp)
	if !anlVerifyPolicyTests(good, kp.Public) {
		t.Fatal("a correctly signed document of the right kind must verify")
	}
	wrong := anlSignPolicyTests(map[string]any{"kind": "something-else", "policy_digest": "d"}, kp)
	if anlVerifyPolicyTests(wrong, kp.Public) {
		t.Fatal("a validly signed document of another kind must be refused")
	}
}

func TestM2xBoundaryTestsSkipAPermitThatCanNeverBeAdmitted(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a", "where": []any{
		map[string]any{"field": "action.params.x", "op": "eq", "value": float64(1)},
		map[string]any{"field": "action.params.x", "op": "eq", "value": float64(2)},
	}}}}
	doc := anlGenerateBoundaryTests(policy, nil)
	for _, c := range doc["cases"].([]any) {
		if strings.Contains(c.(map[string]any)["name"].(string), "minimal admitted action") {
			t.Fatalf("an unsatisfiable permit has no admitted action: %v", c)
		}
	}
}
