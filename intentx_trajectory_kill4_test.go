package pca

import "testing"

func p3xTrajAccPsi(accs ...any) map[string]any {
	return map[string]any{"monitors": []any{}, "accumulators": accs}
}

func p3xTrajAcc(domainMax float64, sel map[string]any) map[string]any {
	return map[string]any{"id": "a", "holder": map[string]any{"kind": "site_local"}, "domain_max": domainMax, "sel": sel}
}

// A verb declared twice in the schema is read from its first declaration.
func TestP3xAugmentOmegaSelectedUsesTheFirstDeclarationOfTheVerb(t *testing.T) {
	psi := p3xTrajAccPsi(p3xTrajAcc(100, map[string]any{"accumulates_into": "usd"}))
	schema := map[string]any{"verbs": []any{
		map[string]any{"verb": "pay", "params": map[string]any{"action.params.amt": map[string]any{"type": "integer", "accumulates_into": []any{"usd"}}}},
		map[string]any{"verb": "pay", "params": map[string]any{}},
	}}
	out := ixAugmentOmega(n6yAugOmega(), psi, map[string]any{"scope": "selected", "schema": schema})
	if dims := ixL(ixM(ixL(out["verbs"])[0])["dims"]); len(dims) != 1 {
		t.Fatalf("the first declaration selects the verb: %v", dims)
	}
}

// A declaration whose accumulation parameters cannot be read is a throw, not an unselected verb.
func TestP3xAugmentOmegaSelectedThrowsOnAnUnreadableDeclaration(t *testing.T) {
	psi := p3xTrajAccPsi(p3xTrajAcc(100, map[string]any{"accumulates_into": "usd"}))
	schema := map[string]any{"verbs": []any{map[string]any{"verb": "pay"}}}
	defer func() {
		r := recover()
		th, ok := r.(ixThrow)
		if !ok || th.msg != "accumulationParams throws" {
			t.Fatalf("recovered %#v", r)
		}
	}()
	ixAugmentOmega(n6yAugOmega(), psi, map[string]any{"scope": "selected", "schema": schema})
}

// Two dimensions with the same path keep their declaration order (the sort is stable).
func TestP3xAugmentOmegaKeepsTheOrderOfEqualPaths(t *testing.T) {
	psi := p3xTrajAccPsi(p3xTrajAcc(10, nil), p3xTrajAcc(20, nil))
	out := ixAugmentOmega(n6yAugOmega(), psi, map[string]any{})
	dims := ixL(ixM(ixL(out["verbs"])[0])["dims"])
	if len(dims) != 2 || ixM(dims[0])["hi"] != 10.0 || ixM(dims[1])["hi"] != 20.0 {
		t.Fatalf("dims %v", dims)
	}
}

// A canon dimension is only set when the candidate actually carries the parameter.
func TestP3xLiftActionCanonSkipsAnAbsentParameter(t *testing.T) {
	path := "env.canon.flag"
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "v", "dims": []any{map[string]any{"path": path}}}}}
	schema := map[string]any{"verbs": []any{
		map[string]any{"verb": "v", "params": map[string]any{"action.params.flag": map[string]any{"type": "boolean"}}},
	}}
	cand := map[string]any{"id": "e", "verb": "v", "resource": "r", "params": map[string]any{}, "t": 1.0}
	lifted := ixLiftAction(omega, map[string]any{}, []any{}, cand, schema)
	if lifted == nil {
		t.Fatal("the verb is in the space")
	}
	if _, has := ixM(lifted["values"])[path]; has {
		t.Fatalf("an absent parameter gives no canonical value: %v", lifted["values"])
	}
}

// With two accumulators of one id, the first one is read and the second is never evaluated.
func TestP3xLiftActionFirstAccumulatorOfAnIdWins(t *testing.T) {
	path := ixAccDimPath("a")
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "v", "dims": []any{map[string]any{"path": path}}}}}
	first := map[string]any{"id": "a", "agg": "sum", "val": "action.params.total", "sel": map[string]any{"verbs": []any{"v"}}, "win": map[string]any{"kind": "task"}}
	second := map[string]any{"id": "a", "agg": "bogus", "val": "action.params.total", "sel": map[string]any{"verbs": []any{"v"}}, "win": map[string]any{"kind": "task"}}
	psi := map[string]any{"accumulators": []any{first, second}}
	cand := map[string]any{"id": "e", "verb": "v", "resource": "r", "params": map[string]any{"total": jnum(5)}, "t": jnum(2)}
	lifted := ixLiftAction(omega, psi, []any{}, cand, nil)
	if lifted == nil || ixM(lifted["values"])[path] != 5.0 {
		t.Fatalf("lifted %#v", lifted)
	}
}

// A unit named by an accumulates_into tag gets its per-task spend accumulator.
func TestP3xDefaultAccumulatorsOneSumPerTaggedUnit(t *testing.T) {
	schema := map[string]any{"verbs": []any{map[string]any{"verb": "pay", "params": map[string]any{
		"action.params.amt": map[string]any{"type": "integer", "accumulates_into": []any{"usd"}}}}}}
	out := ixDefaultAccumulators(schema, map[string]any{"spendDomainMax": 100.0})
	if len(out) != 2 || ixM(out[0])["id"] != "spend_usd" || ixM(out[0])["unit"] != "usd" || ixM(out[1])["id"] != "questions" {
		t.Fatalf("out %v", out)
	}
}
