package pca

import (
	"fmt"
	"testing"
)

func k8xVetoCtx(params map[string]any) map[string]any {
	return map[string]any{"action": map[string]any{"verb": "a", "resource": "x", "params": params}}
}

func TestAnalyzerResidualK8xVetoOverValueClasses(t *testing.T) {
	v := map[string]any{"id": "v1", "kind": "deny", "when": map[string]any{"verb": "*"},
		"over": map[string]any{"path": "action.params.amount", "threshold": 10.0}}
	for name, c := range map[string]struct {
		params map[string]any
		keep   bool
	}{
		"zero is not over":      {map[string]any{"amount": 0.0}, false},
		"negative is over":      {map[string]any{"amount": -5.0}, true},
		"non-number is over":    {map[string]any{"amount": "abc"}, true},
		"missing path is over":  {map[string]any{}, true},
		"above threshold":       {map[string]any{"amount": 11.0}, true},
		"at the threshold":      {map[string]any{"amount": 10.0}, false},
	} {
		got := anlPeVeto(v, k8xVetoCtx(c.params), nil, true, true)
		if (got != nil) != c.keep {
			t.Errorf("%s: kept=%v want %v (%v)", name, got != nil, c.keep, got)
		}
	}
}

func TestAnalyzerResidualK8xVetoResourceCarriedOnlyWhenUnknown(t *testing.T) {
	ctx := k8xVetoCtx(map[string]any{})
	mk := func(when map[string]any) map[string]any {
		return map[string]any{"id": "v1", "kind": "deny", "when": when}
	}
	got := anlPeVeto(mk(map[string]any{"verb": "*", "resource": "docs"}), ctx, nil, true, false)
	if got == nil || got["when"].(map[string]any)["resource"] != "docs" {
		t.Fatalf("an unknown resource keeps the veto's resource: %v", got)
	}
	got = anlPeVeto(mk(map[string]any{"verb": "*", "resource": "*"}), ctx, nil, true, true)
	if got == nil {
		t.Fatal("a veto on every resource applies")
	}
	if _, has := got["when"].(map[string]any)["resource"]; has {
		t.Fatalf("a known resource is not carried: %v", got)
	}
	got = anlPeVeto(mk(map[string]any{"verb": "*"}), ctx, nil, true, false)
	if got == nil {
		t.Fatal("a veto without a resource applies")
	}
	if _, has := got["when"].(map[string]any)["resource"]; has {
		t.Fatalf("an absent resource is not invented: %v", got)
	}
}

func TestAnalyzerResidualK8xAlwaysNeedsEveryPartUnconditionalAndUnvetoed(t *testing.T) {
	known := map[string]any{"verb": "a", "resource": "x"}
	cond := anlResidual(kill5ResPolicy(kill5ResCond("action.params.amount", 5.0)), known, nil)
	if cond["decision"] != "conditional" {
		t.Fatalf("a predicate with a condition is conditional: %v", cond)
	}
	veto := map[string]any{
		"predicates": []any{map[string]any{"verb": "a", "resource": "*"}},
		"vetoes":     []any{map[string]any{"id": "v1", "kind": "approval", "when": map[string]any{"verb": "a"}}},
	}
	if res := anlResidual(veto, known, nil); res["decision"] != "conditional" {
		t.Fatalf("a live veto keeps the residual conditional: %v", res)
	}
}

func TestAnalyzerResidualK8xEvaluateBindsParamsOnlyWhenPresent(t *testing.T) {
	r := map[string]any{"decision": "conditional", "policy": map[string]any{"predicates": []any{map[string]any{
		"verb": "a", "resource": "*", "where": []any{map[string]any{"field": "action.params", "op": "exists", "value": true}}}}}}
	noParams := map[string]any{"action": map[string]any{"verb": "a", "resource": "x"}}
	if got := anlEvaluateResidual(r, noParams); got != "deny" {
		t.Fatalf("no params: %q", got)
	}
	withParams := map[string]any{"action": map[string]any{"verb": "a", "resource": "x", "params": map[string]any{}}}
	if got := anlEvaluateResidual(r, withParams); got != "allow" {
		t.Fatalf("params present: %q", got)
	}
}

func TestAnalyzerResidualK8xWhatMayIDoApprovalResourceIsNotAutonomous(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{map[string]any{"verb": "a", "resource": "*"}},
		"vetoes":     []any{map[string]any{"id": "v1", "kind": "approval", "when": map[string]any{"verb": "a", "resource": "docs"}}},
	}
	res := anlWhatMayIDo(policy, kill5ResVerbs(), nil, nil)
	if len(res) != 1 {
		t.Fatalf("%v", res)
	}
	rs := res[0].(map[string]any)["resources"].(map[string]any)
	if got := fmt.Sprint(rs["autonomous"]); got != "[]" {
		t.Fatalf("autonomous %v", rs)
	}
	if got := fmt.Sprint(rs["withApproval"]); got != "[docs]" {
		t.Fatalf("withApproval %v", rs)
	}
}
