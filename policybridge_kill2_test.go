package pca

import (
	"reflect"
	"strings"
	"testing"
)

func TestPolicyBridgeKill2LikeGlob(t *testing.T) {
	for _, c := range [][2]string{
		{`a\`, `a\\`},       // a trailing backslash is a literal backslash
		{`\*`, `\*`},        // an escaped star stays a literal star
		{`a\*b?`, `a\*b\?`}, // a bare star is the glob star, a question mark is escaped
		{`x\y`, `xy`},       // any other escaped character is itself
		{`\\`, `\\`},        // an escaped backslash
		{`a*b`, `a*b`},
	} {
		if got := pbCedarLikeToGlob(c[0]); got != c[1] {
			t.Errorf("pbCedarLikeToGlob(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}

func TestPolicyBridgeKill2GuardedPaths(t *testing.T) {
	for _, c := range []struct {
		field string
		has   bool
		want  []string
	}{
		{"subject.id", true, nil}, {"subject.a", true, []string{"subject.a"}}, {"subject.a", false, nil},
		{"env.x", true, []string{"env.x"}}, {"env.x", false, nil}, {"env", true, nil},
		{"env.entity_parents", true, nil}, {"env.entity_parents.x", true, nil},
		{"action.resource", true, nil}, {"action.verb", true, nil}, {"other.x", true, nil},
	} {
		if got := pbGuardedPaths(c.field, c.has); !reflect.DeepEqual(got, c.want) {
			t.Errorf("pbGuardedPaths(%q, %v) = %v, want %v", c.field, c.has, got, c.want)
		}
	}
}

func TestPolicyBridgeKill2Combinators(t *testing.T) {
	a, b := map[string]any{"field": "x", "op": "exists"}, map[string]any{"field": "y", "op": "exists"}
	if got := pbAnyOf([]any{a}); !reflect.DeepEqual(got, any(a)) {
		t.Errorf("one any_of member is itself: %v", got)
	}
	if got := pbAnyOf([]any{a, b}); !reflect.DeepEqual(got, any(map[string]any{"any_of": []any{a, b}})) {
		t.Errorf("any_of: %v", got)
	}
	if got := pbAllOf([]any{a}); !reflect.DeepEqual(got, any(a)) {
		t.Errorf("one all_of member is itself: %v", got)
	}
}

func TestPolicyBridgeKill2NoErrorExists(t *testing.T) {
	// the parent of the tested attribute must exist (two segments are enough, env.resource needs three)
	if got := pbNoError(map[string]any{"field": "subject.a.b", "op": "exists"}); !reflect.DeepEqual(got, pbExists("subject.a")) {
		t.Errorf("subject.a.b: %v", got)
	}
	if got := pbNoError(map[string]any{"field": "subject.a", "op": "exists"}); got != nil {
		t.Errorf("subject.a has no parent to guard: %v", got)
	}
	if got := pbNoError(map[string]any{"field": "env.resource.a.b", "op": "exists"}); !reflect.DeepEqual(got, pbExists("env.resource.a")) {
		t.Errorf("env.resource.a.b: %v", got)
	}
	if got := pbNoError(map[string]any{"field": "env.resource.a", "op": "exists"}); got != nil {
		t.Errorf("env.resource.a: %v", got)
	}
}

func kwpbReport(t *testing.T, res map[string]any, key string) []any {
	t.Helper()
	l, _ := res["report"].(map[string]any)[key].([]any)
	return l
}

func TestPolicyBridgeKill2CedarScopeResource(t *testing.T) {
	res := TranslateCedar(`permit(principal, action, resource == foo);`, false)
	errs := kwpbReport(t, res, "errors")
	if len(errs) != 1 || !strings.Contains(errs[0].(string), `resource == expects an entity, got "foo"`) || len(res["predicates"].([]any)) != 0 {
		t.Fatalf("a resource that is not an entity is refused: %v %v", errs, res["predicates"])
	}
	ok := TranslateCedar(`permit(principal, action, resource == Doc::"d1");`, false)
	p := ok["predicates"].([]any)
	if len(p) != 1 || p[0].(map[string]any)["resource"] != `Doc::d1` {
		t.Fatalf("entity resource: %v", ok)
	}
}

func TestPolicyBridgeKill2CedarAdjacentBlocks(t *testing.T) {
	res := TranslateCedar(`permit(principal, action, resource) when { context.a == 1 }when { context.b == 2 };`, false)
	p := res["predicates"].([]any)
	if len(p) != 1 {
		t.Fatalf("predicates: %v", res)
	}
	where := p[0].(map[string]any)["where"].([]any)
	if len(where) != 2 || !reflect.DeepEqual(where[1], any(map[string]any{"field": "env.b", "op": "eq", "value": 2.0})) {
		t.Fatalf("both blocks are read: %v", where)
	}
}

func TestPolicyBridgeKill2CedarEmptyVerbSet(t *testing.T) {
	res := TranslateCedar(`permit(principal, action, resource) when { action in [] };`, false)
	if len(res["predicates"].([]any)) != 0 || len(kwpbReport(t, res, "skipped")) != 1 {
		t.Fatalf("an empty action set cannot be modelled: %v", res)
	}
}
