package pca

import (
	"math"
	"reflect"
	"testing"
)

var (
	p4xSym  = map[string]any{"field": "action.params.x", "op": "eq", "value": 1.0}
	p4xSym2 = map[string]any{"field": "action.params.y", "op": "eq", "value": 2.0}
	p4xTrue = map[string]any{"field": "action.verb", "op": "eq", "value": "a"}
	p4xNot  = map[string]any{"field": "action.verb", "op": "eq", "value": "b"}
	p4xUnk  = []string{"action.params"}
)

func TestP4xResidualPeGroupsAndNot(t *testing.T) {
	ctx := kill5ResCtx(nil)
	if r := anlPe(map[string]any{"all_of": []any{p4xTrue, p4xSym}}, ctx, p4xUnk); !r.cond || !reflect.DeepEqual(r.c, p4xSym) {
		t.Errorf("a single symbolic member stands alone: %+v", r)
	}
	want := map[string]any{"all_of": []any{p4xSym, p4xSym2}}
	if r := anlPe(want, ctx, p4xUnk); !r.cond || !reflect.DeepEqual(r.c, want) {
		t.Errorf("two symbolic members stay grouped: %+v", r)
	}
	if r := anlPe(map[string]any{"not": p4xTrue}, ctx, p4xUnk); r.cond || r.v != "false" {
		t.Errorf("not of true: %+v", r)
	}
	if r := anlPe(map[string]any{"not": p4xNot}, ctx, p4xUnk); r.cond || r.v != "true" {
		t.Errorf("not of false: %+v", r)
	}
	if r := anlPe(map[string]any{"not": p4xSym}, ctx, p4xUnk); !r.cond || !reflect.DeepEqual(r.c, map[string]any{"not": p4xSym}) {
		t.Errorf("not of a symbolic condition: %+v", r)
	}
}

func TestP4xResidualPeAllResults(t *testing.T) {
	ctx := kill5ResCtx(nil)
	for name, c := range map[string]struct {
		where any
		kind  string
		v     string
	}{
		"undefined":    {anlUndef, "v", "true"},
		"not a list":   {"x", "v", "unknown"},
		"only true":    {[]any{p4xTrue}, "v", "true"},
		"a false one":  {[]any{p4xNot, p4xSym}, "v", "false"},
		"only symbols": {[]any{p4xSym}, "cs", ""},
	} {
		kind, v, cs := anlPeAll(c.where, ctx, p4xUnk)
		if kind != c.kind || v != c.v {
			t.Errorf("%s: %q %q", name, kind, v)
		}
		if (c.kind == "cs") != (cs != nil) {
			t.Errorf("%s: conditions %v", name, cs)
		}
	}
	if _, _, cs := anlPeAll([]any{p4xTrue, p4xSym}, ctx, p4xUnk); !reflect.DeepEqual(cs, []any{p4xSym}) {
		t.Errorf("the true member is dropped: %v", cs)
	}
}

func TestP4xResidualContextCarriesTheReversibilityClass(t *testing.T) {
	a := anlContextOfKnown(map[string]any{"verb": "a", "reversibilityClass": "rate_limited"})["action"].(map[string]any)
	if a["reversibility_class"] != "rate_limited" {
		t.Errorf("%v", a)
	}
	b := anlContextOfKnown(map[string]any{"verb": "a"})["action"].(map[string]any)
	if _, has := b["reversibility_class"]; has {
		t.Errorf("an absent class is not invented: %v", b)
	}
}

func TestP4xResidualPolicyDigestRefusesUnencodable(t *testing.T) {
	model := map[string]any{"predicates": []any{math.NaN()}, "caveats": []any{}, "vetoes": []any{}, "tighten": []any{}, "meets": []any{}}
	gbkFails(t, func() any { return anlPolicyDigestOf(model) }, "policy digest")
}

func TestP4xResidualPatternMatchLeavesUndefinedMembersOut(t *testing.T) {
	ctx := k8xVetoCtx(map[string]any{})
	if !anlPm(anlUndef, "*", ctx) || !anlPm("a", anlUndef, ctx) {
		t.Error("an undefined member matches anything")
	}
	if anlPm("zzz", "*", ctx) {
		t.Error("a different verb does not match")
	}
}

func TestP4xResidualPartSkipsJunkAndReducesTighten(t *testing.T) {
	ctx := anlContextOfKnown(map[string]any{"verb": "a", "resource": "x"})
	part := map[string]any{
		"predicates": []any{"junk", map[string]any{"verb": "a", "resource": "*"}},
		"caveats":    []any{},
		"vetoes":     []any{},
		"tighten":    []any{map[string]any{"id": "t1", "when": map[string]any{"all_of": []any{p4xTrue, p4xSym}}}, map[string]any{"id": "t2", "when": p4xNot}},
	}
	got := anlResidualPart(part, ctx, p4xUnk, true, true)
	if preds := got["predicates"].([]any); len(preds) != 1 || preds[0].(map[string]any)["verb"] != "*" {
		t.Errorf("predicates %v", got["predicates"])
	}
	tg := got["tighten"].([]any)
	if len(tg) != 1 || !reflect.DeepEqual(tg[0].(map[string]any)["when"], p4xSym) {
		t.Errorf("a rule that cannot hold is dropped and a decided member is reduced away: %v", tg)
	}
}

func TestP4xResidualVetoGuards(t *testing.T) {
	ctx := k8xVetoCtx(map[string]any{})
	mk := func(when map[string]any, extra map[string]any) map[string]any {
		v := map[string]any{"id": "v1", "kind": "deny", "when": when}
		for k, x := range extra {
			v[k] = x
		}
		return v
	}
	if got := anlPeVeto(mk(map[string]any{"verb": "zzz"}, nil), ctx, p4xUnk, true, true); got != nil {
		t.Errorf("a veto on another verb is dropped: %v", got)
	}
	if got := anlPeVeto(mk(map[string]any{"verb": "*", "resource": "other"}, nil), ctx, p4xUnk, true, true); got != nil {
		t.Errorf("a veto on another known resource is dropped: %v", got)
	}
	if got := anlPeVeto(mk(map[string]any{"verb": "*", "resource": "x"}, nil), ctx, p4xUnk, true, true); got == nil {
		t.Error("a veto on the known resource stays")
	} else if _, has := got["when"].(map[string]any)["resource"]; has {
		t.Errorf("a known resource is not carried: %v", got)
	}
	if got := anlPeVeto(mk(map[string]any{"verb": "*"}, nil), ctx, p4xUnk, true, true); got == nil {
		t.Error("a veto without a resource stays")
	}
	got := anlPeVeto(mk(map[string]any{"verb": "*", "resource": "other"}, nil), ctx, p4xUnk, true, false)
	if got == nil || got["when"].(map[string]any)["resource"] != "other" {
		t.Errorf("an unknown resource keeps the veto's resource: %v", got)
	}
	// the where list: a clean false removes the veto, a clean true keeps it without a condition
	if got := anlPeVeto(mk(map[string]any{"verb": "*", "where": []any{p4xNot}}, nil), ctx, p4xUnk, true, true); got != nil {
		t.Errorf("a false where removes the veto: %v", got)
	}
	got = anlPeVeto(mk(map[string]any{"verb": "*", "where": []any{p4xTrue}}, nil), ctx, p4xUnk, true, true)
	if got == nil {
		t.Fatal("a true where keeps the veto")
	}
	if _, has := got["when"].(map[string]any)["where"]; has {
		t.Errorf("a decided where is not carried: %v", got)
	}
	got = anlPeVeto(mk(map[string]any{"verb": "*", "where": []any{p4xSym}}, nil), ctx, p4xUnk, true, true)
	if got == nil || !reflect.DeepEqual(got["when"].(map[string]any)["where"], []any{p4xSym}) {
		t.Errorf("a symbolic where is carried: %v", got)
	}
}

func TestP4xResidualVetoUnless(t *testing.T) {
	ctx := k8xVetoCtx(map[string]any{})
	mk := func(kind string, unless any) map[string]any {
		return map[string]any{"id": "v1", "kind": kind, "when": map[string]any{"verb": "*"}, "unless": unless}
	}
	if got := anlPeVeto(mk("deny", []any{p4xSym}), ctx, p4xUnk, true, true); got == nil || !reflect.DeepEqual(got["unless"], []any{p4xSym}) {
		t.Errorf("a symbolic exception is carried: %v", got)
	}
	if got := anlPeVeto(mk("deny", []any{p4xTrue}), ctx, p4xUnk, true, true); got != nil {
		t.Errorf("an exception that certainly holds drops the veto: %v", got)
	}
	got := anlPeVeto(mk("deny", []any{p4xNot}), ctx, p4xUnk, true, true)
	if got == nil {
		t.Fatal("an exception that cannot hold keeps the veto")
	}
	if _, has := got["unless"]; has {
		t.Errorf("a decided-false exception is not carried: %v", got)
	}
	if got := anlPeVeto(mk("approval", []any{p4xTrue}), ctx, p4xUnk, true, true); got == nil || !reflect.DeepEqual(got["unless"], []any{p4xTrue}) {
		t.Errorf("an approval veto carries its evidence and is never dropped by it: %v", got)
	}
}

func TestP4xResidualReversibilityCapBoundary(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{map[string]any{"verb": "a", "resource": "*"}},
		"caveats":    []any{map[string]any{"type": "reversibility_max", "class": "rate_limited"}},
	}
	for class, never := range map[string]bool{"reversible": false, "rate_limited": false, "irreversible": true} {
		res := anlResidual(policy, map[string]any{"verb": "a", "reversibilityClass": class}, nil)
		if (res["decision"] == "never") != never {
			t.Errorf("%s: %v", class, res)
		}
	}
}

func p4xParams(t *testing.T, policy map[string]any, name string, decl map[string]any) map[string]any {
	t.Helper()
	res := anlWhatMayIDo(policy, []any{map[string]any{"verb": "a", "params": map[string]any{name: decl}}}, nil, nil)
	if len(res) != 1 {
		t.Fatalf("%v", res)
	}
	return res[0].(map[string]any)["params"].(map[string]any)[name].(map[string]any)
}

func p4xAmount(op string, v float64) map[string]any {
	return kill5ResPolicy(map[string]any{"field": "action.params.amount", "op": op, "value": v})
}

func TestP4xWhatMayIDoNumericParams(t *testing.T) {
	// one allowed number is enough for a numeric domain
	if got := p4xParams(t, p4xAmount("eq", 5), "amount", map[string]any{}); got["kind"] != "numeric" {
		t.Errorf("one value: %v", got)
	}
	// the declared lower bound clips an open range only when the range starts below it
	got := p4xParams(t, p4xAmount("gt", 5), "amount", map[string]any{"min": 5.0})
	if want := []any{map[string]any{"lo": 5.0}}; !reflect.DeepEqual(got["autonomous"], want) {
		t.Errorf("lo == min stays open: %v", got["autonomous"])
	}
	got = p4xParams(t, p4xAmount("lt", 5), "amount", map[string]any{"max": 5.0})
	if want := []any{map[string]any{"hi": 5.0}}; !reflect.DeepEqual(got["autonomous"], want) {
		t.Errorf("hi == max stays open: %v", got["autonomous"])
	}
}

func TestP4xWhatMayIDoStatusAndOtherWithApproval(t *testing.T) {
	approve := func(when map[string]any) map[string]any {
		return map[string]any{
			"predicates": []any{map[string]any{"verb": "a", "resource": "*"}},
			"vetoes":     []any{map[string]any{"id": "v1", "kind": "approval", "when": when}},
		}
	}
	res := anlWhatMayIDo(approve(map[string]any{"verb": "a"}), kill5ResVerbs(), nil, nil)
	if got := res[0].(map[string]any)["status"]; got != "needs-approval" {
		t.Errorf("status %v", got)
	}
	// every value but "x" needs approval, so the fresh value is approval-only and not autonomous
	when := map[string]any{"verb": "a", "where": []any{map[string]any{"field": "action.params.kind", "op": "ne", "value": "x"}}}
	got := p4xParams(t, approve(when), "kind", map[string]any{})
	if got["kind"] != "enum" || got["otherWithApproval"] != true || got["otherAutonomous"] != false {
		t.Errorf("%v", got)
	}
}
