package pca

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestP2xPolicyBridgeEvaluateFailsClosedOnAPanic(t *testing.T) {
	ctx := map[string]any{"action": map[string]any{"verb": "v", "resource": "r"}}
	res := map[string]any{"denies": []any{}, "predicates": []any{map[string]any{"verb": "other"}}}
	old := pbFirstUnmetLimit
	pbFirstUnmetLimit = func([]any, map[string]any, *regexBudget) (string, bool) { panic("boom") }
	defer func() { pbFirstUnmetLimit = old }()
	d, err := PolicyBridgeDecide(res, ctx)
	if err != nil || d["allowed"] != false || d["reason"] != "predicate evaluation error (fail closed)" {
		t.Fatalf("%v %v", d, err)
	}
}

func TestP2xPolicyBridgeCedarBlockRightAfterTheScope(t *testing.T) {
	res := TranslateCedar(`permit(principal, action, resource)when { context.a == 1 };`, false)
	p := res["predicates"].([]any)
	if len(p) != 1 {
		t.Fatalf("predicates: %v", res)
	}
	where, _ := p[0].(map[string]any)["where"].([]any)
	if len(where) != 1 || !reflect.DeepEqual(where[0], any(map[string]any{"field": "env.a", "op": "eq", "value": 1.0})) {
		t.Fatalf("the block at offset zero is read: %v", where)
	}
}

func TestP2xPolicyBridgeActionComparisonNeedsAnEntity(t *testing.T) {
	if got := pbParseAtom("action == foo"); got != nil {
		t.Fatalf("a non-entity action operand is refused: %v", got)
	}
	if got := pbParseAtom(`action == Action::"read"`); got == nil || got["value"] != "read" {
		t.Fatalf("an entity action operand: %v", got)
	}
}

func TestP2xPolicyBridgeSetLiteralNeedsBrackets(t *testing.T) {
	for _, s := range []string{"12", "ab", "5"} {
		if v, ok := pbSetLiteral(s); ok || v != nil {
			t.Errorf("%q is not a set: %v %v", s, v, ok)
		}
	}
	if v, ok := pbSetLiteral("[1]"); !ok || len(v) != 1 {
		t.Errorf("an array literal: %v %v", v, ok)
	}
}

func TestP2xPolicyBridgeNoErrorOfNegationAndUnguardedParents(t *testing.T) {
	got := pbNoError(map[string]any{"not": map[string]any{"field": "subject.a", "op": "eq", "value": 1.0}})
	if !reflect.DeepEqual(got, pbExists("subject.a")) {
		t.Errorf("a negation guards what its operand reads: %v", got)
	}
	if got := pbNoError(map[string]any{"field": "other.x.y", "op": "exists"}); got != nil {
		t.Errorf("an unguardable parent needs no guard: %v", got)
	}
}

func TestP2xPolicyBridgeRegoSharedVerbsStayAList(t *testing.T) {
	res := RegoToPca("package p\ndefault allow = false\nallow {\n  input.action in [\"read\", \"write\"]\n  input.action in [\"read\", \"write\"]\n}\n")
	p := res["predicates"].([]any)
	if len(p) != 1 || !reflect.DeepEqual(p[0].(map[string]any)["verb"], any([]any{"read", "write"})) {
		t.Fatalf("predicates: %v", res["predicates"])
	}
}

func TestP2xPolicyBridgeRegoEmptyResourceHasNoOnClause(t *testing.T) {
	res := RegoToPca("package p\ndefault allow = false\nallow {\n  input.resource == \"\"\n}\n")
	p := res["predicates"].([]any)
	if len(p) != 1 || p[0].(map[string]any)["resource"] != "" {
		t.Fatalf("predicates: %v", res["predicates"])
	}
	for _, s := range kwpbReport(t, res, "translated") {
		if strings.Contains(s.(string), " on ") {
			t.Fatalf("an empty resource is not named: %q", s)
		}
	}
}

func TestP2xPolicyBridgeOpenfgaUsersetParentIsStripped(t *testing.T) {
	m := kwpb3Model(map[string]any{
		"parent": map[string]any{"this": map[string]any{}},
		"viewer": map[string]any{"union": map[string]any{"child": []any{
			map[string]any{"this": map[string]any{}},
			map[string]any{"tupleToUserset": map[string]any{
				"tupleset":        map[string]any{"relation": "parent"},
				"computedUserset": map[string]any{"relation": "viewer"},
			}},
		}}},
	})
	res := OpenfgaToPca(m, []any{kwpb3Tuple("user:alice", "viewer", "doc:p"), kwpb3Tuple("doc:p#member", "parent", "doc:c")})
	if !kwpb3Verbs(res)["viewer|doc:c"] {
		t.Fatalf("a parent named as a userset resolves to its object: %v", kwpb3Verbs(res))
	}
}

func TestP2xPolicyBridgeOpenfgaTtuHopsAreDepthBounded(t *testing.T) {
	m := kwpb3Model(map[string]any{
		"parent": map[string]any{"this": map[string]any{}},
		"viewer": map[string]any{"union": map[string]any{"child": []any{
			map[string]any{"this": map[string]any{}},
			map[string]any{"tupleToUserset": map[string]any{
				"tupleset":        map[string]any{"relation": "parent"},
				"computedUserset": map[string]any{"relation": "viewer"},
			}},
		}}},
	})
	tuples := []any{kwpb3Tuple("user:alice", "viewer", "doc:o33")}
	for i := 0; i < 33; i++ {
		tuples = append(tuples, kwpb3Tuple(fmt.Sprintf("doc:o%d", i+1), "parent", fmt.Sprintf("doc:o%d", i)))
	}
	v := kwpb3Verbs(OpenfgaToPca(m, tuples))
	if !v["viewer|doc:o1"] || v["viewer|doc:o0"] {
		t.Fatalf("32 hops hold and 33 do not: %v", v)
	}
}

func TestP2xPolicyBridgeOpenfgaPublicTupleDoesNotGrantOtherRelations(t *testing.T) {
	m := kwpb3Model(map[string]any{"r1": map[string]any{"this": map[string]any{}}, "r2": map[string]any{"this": map[string]any{}}})
	res := OpenfgaToPca(m, []any{kwpb3Tuple("user:*", "r1", "doc:1"), kwpb3Tuple("user:alice", "r2", "doc:1")})
	if n := len(res["predicates"].([]any)); n != 3 {
		t.Fatalf("r1 for alice, r1 for everyone, r2 for alice: got %d: %v", n, res["predicates"])
	}
}

func TestP2xPolicyBridgeOpenfgaShortWildcardType(t *testing.T) {
	m := kwpb3Model(map[string]any{"viewer": map[string]any{"this": map[string]any{}}})
	res := OpenfgaToPca(m, []any{kwpb3Tuple("a:*", "viewer", "doc:1")})
	p := res["predicates"].([]any)
	if len(p) != 1 {
		t.Fatalf("predicates: %v", p)
	}
	where := p[0].(map[string]any)["where"].([]any)
	if !reflect.DeepEqual(where[0], any(map[string]any{"field": "subject.id", "op": "like", "value": "a:*"})) {
		t.Fatalf("a one-letter type is still a public tuple: %v", where)
	}
}
