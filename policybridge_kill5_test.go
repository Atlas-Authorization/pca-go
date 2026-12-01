package pca

import (
	"reflect"
	"testing"
)

// policybridge.go pbParseAtom: the operand starts right after the comparison token, whatever the token's length, with no padding.
func TestK6xPolicyBridgeAtomOperandStart(t *testing.T) {
	for tok, op := range map[string]string{"==": "eq", "!=": "ne", "<=": "lte", ">=": "gte", "<": "lt", ">": "gt"} {
		tight := pbParseAtom("context.a" + tok + "17")
		if tight == nil || tight["op"] != op || tight["field"] != "env.a" {
			t.Fatalf("%s: %v", tok, tight)
		}
		if loose := pbParseAtom("context.a " + tok + " 17"); !reflect.DeepEqual(tight, loose) {
			t.Fatalf("%s: tight %v loose %v", tok, tight, loose)
		}
	}
}

// policybridge.go pbRegoRule: two action selectors that share one verb narrow to that single verb, however often the second names it.
func TestK6xPolicyBridgeRegoVerbIntersectionDeduplicates(t *testing.T) {
	res := RegoToPca("package p\ndefault allow = false\nallow {\n  input.action in [\"read\"]\n  input.action in [\"read\", \"read\"]\n}\n")
	p := res["predicates"].([]any)
	if len(p) != 1 || p[0].(map[string]any)["verb"] != "read" {
		t.Fatalf("predicates: %v", res["predicates"])
	}
}

// policybridge.go PolicyBridgeDecide: a report whose errors member is null, or a null denies member, cannot be read and is an error.
func TestK6xPolicyBridgeDecideNullMembers(t *testing.T) {
	ctx := map[string]any{}
	if out, err := PolicyBridgeDecide(map[string]any{"report": map[string]any{"errors": nil}, "denies": []any{}, "predicates": []any{}}, ctx); err == nil {
		t.Fatalf("null report.errors: %v", out)
	}
	if out, err := PolicyBridgeDecide(map[string]any{"denies": nil, "predicates": []any{}}, ctx); err == nil {
		t.Fatalf("null denies: %v", out)
	}
}
