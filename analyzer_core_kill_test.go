package pca

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func killCoreKinds(kinds []any) string { return fmt.Sprint(kinds) }

func killCorePermitA() map[string]any { return map[string]any{"verb": "a", "resource": "*"} }

func TestKillCoreUndecidableWholeParamsObject(t *testing.T) {
	pred := map[string]any{"verb": "a", "where": []any{map[string]any{"field": "action.params", "op": "eq", "value": "x"}}}
	got := anlDetectUndecidable([]any{pred})
	if len(got) != 1 || got[0] != "condition on the whole `action.params` object is not enumerated precisely" {
		t.Fatalf("reasons: %v", got)
	}
}

func TestKillCoreInsertReplacesLeafWithObject(t *testing.T) {
	root := map[string]any{}
	anlInsert(root, []string{"p"}, "leaf")
	anlInsert(root, []string{"p", "x"}, 1.0)
	got := anlMaterialize(root).(map[string]any)
	p, ok := got["p"].(map[string]any)
	if !ok || p["x"] != 1.0 || len(p) != 1 {
		t.Fatalf("materialized: %v", got)
	}
}

func TestKillCoreBuildRootsIgnoresUnknownAndShortPaths(t *testing.T) {
	asg := &anlAsg{m: map[string]any{}}
	asg.set("foo.bar", 1.0)
	asg.set("action", 2.0)
	roots := anlBuildRoots(&anlRep{verb: "v", resource: anlUndef, revClass: nil, asg: asg})
	act := roots["action"].(map[string]any)
	if act["verb"] != "v" {
		t.Fatalf("verb: %v", act)
	}
	if _, has := act["resource"]; has {
		t.Fatalf("an undefined resource must be absent: %v", act)
	}
	if _, has := act["reversibility_class"]; has {
		t.Fatalf("no class expected: %v", act)
	}
	if p := act["params"].(map[string]any); len(p) != 0 {
		t.Fatalf("params: %v", p)
	}
	if len(roots["subject"].(map[string]any)) != 0 || len(roots["env"].(map[string]any)) != 0 {
		t.Fatalf("roots: %v", roots)
	}
}

func TestKillCoreBuildRootsActionMembers(t *testing.T) {
	asg := &anlAsg{m: map[string]any{}}
	asg.set("action.params", "whole")
	asg.set("action.foo", 7.0)
	roots := anlBuildRoots(&anlRep{verb: "v", resource: "r", revClass: nil, asg: asg})
	act := roots["action"].(map[string]any)
	if p, ok := act["params"].(map[string]any); !ok || len(p) != 0 {
		t.Fatalf("a leaf under params must not replace the params object: %v", act["params"])
	}
	if act["foo"] != 7.0 {
		t.Fatalf("foo: %v", act)
	}
	asg2 := &anlAsg{m: map[string]any{}}
	asg2.set("action.params.x", 2.0)
	act2 := anlBuildRoots(&anlRep{verb: "v", resource: "r", asg: asg2})["action"].(map[string]any)
	if p, ok := act2["params"].(map[string]any); !ok || p["x"] != 2.0 {
		t.Fatalf("params: %v", act2["params"])
	}
}

func TestKillCoreBuildRootsReversibilityClass(t *testing.T) {
	mk := func(rev any) map[string]any {
		r := anlBuildRoots(&anlRep{verb: "v", resource: "r", revClass: rev, asg: &anlAsg{m: map[string]any{}}})
		return r["action"].(map[string]any)
	}
	if got := mk("reversible")["reversibility_class"]; got != "reversible" {
		t.Fatalf("class: %v", got)
	}
	if _, has := mk(nil)["reversibility_class"]; has {
		t.Fatal("nil class must be absent")
	}
	if _, has := mk(anlUndef)["reversibility_class"]; has {
		t.Fatal("undefined class must be absent")
	}
}

func TestKillCoreRevIndex(t *testing.T) {
	if anlRevIndex(5.0) != -1 || anlRevIndex(nil) != -1 {
		t.Fatal("a non-string class has no index")
	}
	if anlRevIndex("nonsense") != -1 {
		t.Fatal("an unknown class has no index")
	}
	if anlRevIndex("reversible") != 0 || anlRevIndex("irreversible") != 2 {
		t.Fatal("known class indexes")
	}
}

func TestKillCoreMeetEscalationPropagates(t *testing.T) {
	pol := map[string]any{
		"predicates": []any{killCorePermitA()},
		"meet": []any{map[string]any{
			"predicates": []any{killCorePermitA()},
			"vetoes":     []any{map[string]any{"kind": "approval", "when": map[string]any{"verb": "*"}}},
		}},
	}
	ctx := map[string]any{"action": map[string]any{"verb": "a", "resource": "x", "params": map[string]any{}}, "subject": map[string]any{}, "env": map[string]any{}}
	if got := anlDecisionAtContext(anlToModel(pol), ctx); got != "escalate" {
		t.Fatalf("decision: %q", got)
	}
}

func TestKillCoreContextOfActionReversibilityClass(t *testing.T) {
	ctx := anlContextOfAction(map[string]any{"verb": "a", "resource": "r", "reversibilityClass": "reversible"})
	if ctx["action"].(map[string]any)["reversibility_class"] != "reversible" {
		t.Fatalf("ctx: %v", ctx)
	}
	ctx = anlContextOfAction(map[string]any{"verb": "a", "resource": "r"})
	if _, has := ctx["action"].(map[string]any)["reversibility_class"]; has {
		t.Fatalf("ctx: %v", ctx)
	}
}

func TestKillCoreRepToActionKeyOrder(t *testing.T) {
	asg := &anlAsg{m: map[string]any{}}
	asg.set("subject.u", 1.0)
	asg.set("env.z", 2.0)
	act := anlRepToAction(&anlRep{verb: "v", resource: "r", revClass: "reversible", asg: asg})
	if got := strings.Join(jsKeys(act), ","); got != "verb,resource,params,reversibilityClass,subject,env" {
		t.Fatalf("key order: %s", got)
	}
}

func TestKillCoreCollectBoundAndLimit(t *testing.T) {
	pr := &anlProbes{verbs: []any{"a", "b", "c"}, resources: []any{"r"}, revClasses: []any{nil}}
	all := func(*anlRep) bool { return true }
	hits, overflow := anlCollect(pr, all, 3, 10)
	if overflow || len(hits) != 3 {
		t.Fatalf("a grid exactly at the bound is searched: %d %v", len(hits), overflow)
	}
	hits, overflow = anlCollect(pr, all, 2, 10)
	if !overflow || hits != nil {
		t.Fatalf("a grid over the bound overflows: %d %v", len(hits), overflow)
	}
	hits, overflow = anlCollect(pr, all, 100, 2)
	if overflow || len(hits) != 2 {
		t.Fatalf("limit: %d %v", len(hits), overflow)
	}
}

func TestKillCoreMergeWitnessReversibilityClass(t *testing.T) {
	witness := map[string]any{"verb": "a", "resource": "r", "params": map[string]any{"x": 1.0}, "reversibilityClass": "reversible"}
	out := anlMergeWitness(witness, map[string]any{"verb": "a", "resource": "r", "reversibilityClass": "irreversible"})
	if out["reversibilityClass"] != "irreversible" {
		t.Fatalf("a provided class wins: %v", out)
	}
	if out["params"].(map[string]any)["x"] != 1.0 {
		t.Fatalf("witness params kept: %v", out)
	}
	out = anlMergeWitness(witness, map[string]any{"verb": "a", "resource": "r"})
	if out["reversibilityClass"] != "reversible" {
		t.Fatalf("witness class fills in: %v", out)
	}
	out = anlMergeWitness(witness, map[string]any{"verb": "a", "resource": "r", "reversibilityClass": nil})
	if out["reversibilityClass"] != "reversible" {
		t.Fatalf("null class falls back to the witness: %v", out)
	}
	bare := map[string]any{"verb": "a", "resource": "r", "params": map[string]any{}}
	out = anlMergeWitness(bare, map[string]any{"verb": "a", "resource": "r", "reversibilityClass": "irreversible"})
	if out["reversibilityClass"] != "irreversible" {
		t.Fatalf("provided class without a witness class: %v", out)
	}
	out = anlMergeWitness(bare, map[string]any{"verb": "a", "resource": "r"})
	if _, has := out["reversibilityClass"]; has {
		t.Fatalf("no class anywhere: %v", out)
	}
}

func TestKillCoreReasonOf(t *testing.T) {
	if anlReasonOf(map[string]any{}) != "unknown" {
		t.Fatal("no reason recorded")
	}
	if anlReasonOf(map[string]any{"caveatReason": "why"}) != "why" {
		t.Fatal("recorded reason")
	}
}

func TestKillCoreAlwaysAllowsOverApproximated(t *testing.T) {
	pol := map[string]any{
		"predicates": []any{killCorePermitA()},
		"vetoes": []any{map[string]any{"kind": "deny", "when": map[string]any{
			"verb":  "b",
			"where": []any{map[string]any{"field": "action.params.q", "op": "like", "value": "x%"}},
		}}},
	}
	res := anlAlwaysAllows(pol, "a", nil)
	want := "over-approximated (`like` condition — matched by over-approximation, not enumerated exactly); cannot prove totality"
	if res["alwaysAllows"] != false || res["approximate"] != true || res["reason"] != want {
		t.Fatalf("result: %v", res)
	}
}

func TestKillCoreScopeMatches(t *testing.T) {
	if !anlScopeMatches("*", 5.0) {
		t.Fatal("the wildcard scope matches anything without reading it")
	}
	if !anlScopeMatches("re:ab", "ab") || anlScopeMatches("re:ab", "abc") {
		t.Fatal("a re: scope is a full regex match")
	}
	if !anlScopeMatches("a*", "abc") || anlScopeMatches("a*", "bcd") {
		t.Fatal("prefix scope")
	}
	if !anlScopeMatches("a", "a") || anlScopeMatches("a", "ab") {
		t.Fatal("exact scope")
	}
}

func TestKillCoreIntentViolationKinds(t *testing.T) {
	act := func(res string, amount any) map[string]any {
		return map[string]any{"verb": "v", "resource": res, "params": map[string]any{"amount": amount}}
	}
	// the first matching scope ends the search: a later non-string scope is never read
	intent := map[string]any{"verbs": []any{"*"}, "resourceScopes": []any{"*", 5.0}}
	if k := anlIntentViolationKinds(act("r", 1.0), intent, "amount", 0.0); len(k) != 0 {
		t.Fatalf("kinds: %v", k)
	}
	if k := anlIntentViolationKinds(act("b", 1.0), map[string]any{"verbs": []any{"*"}, "resourceScopes": []any{"a"}}, "amount", 0.0); killCoreKinds(k) != "[off-scope]" {
		t.Fatalf("off-scope: %v", k)
	}
	if k := anlIntentViolationKinds(act("b", 1.0), map[string]any{"verbs": []any{"*"}, "resourceScopes": []any{"b"}}, "amount", 0.0); len(k) != 0 {
		t.Fatalf("in scope: %v", k)
	}
	if k := anlIntentViolationKinds(act("r", 1.0), map[string]any{"verbs": []any{"x"}}, "amount", 0.0); killCoreKinds(k) != "[off-verb]" {
		t.Fatalf("off-verb: %v", k)
	}
	amt := map[string]any{"verbs": []any{"*"}, "maxAmount": 50.0}
	if k := anlIntentViolationKinds(act("r", "100"), amt, "amount", 0.0); len(k) != 0 {
		t.Fatalf("a numeric string is not an amount: %v", k)
	}
	if k := anlIntentViolationKinds(act("r", 100.0), amt, "amount", 0.0); killCoreKinds(k) != "[over-amount]" {
		t.Fatalf("over: %v", k)
	}
	if k := anlIntentViolationKinds(act("r", -1.0), amt, "amount", 0.0); killCoreKinds(k) != "[under-amount]" {
		t.Fatalf("under: %v", k)
	}
	if k := anlIntentViolationKinds(act("r", 10.0), amt, "amount", 0.0); len(k) != 0 {
		t.Fatalf("inside: %v", k)
	}
}

func TestKillCoreIntentConformanceBound(t *testing.T) {
	pol := map[string]any{"predicates": []any{killCorePermitA()}}
	intent := map[string]any{"verbs": []any{"a"}}
	res := anlIntentConformance(pol, intent, map[string]any{"maxCombinations": 2.0})
	if res["conforms"] != true || res["approximate"] != nil {
		t.Fatalf("a grid exactly at the bound is searched: %v", res)
	}
	res = anlIntentConformance(pol, intent, map[string]any{"maxCombinations": 1.0})
	if res["conforms"] != false || res["approximate"] != true || res["reason"] != "grid exceeded the bound; cannot prove conformance" {
		t.Fatalf("over the bound: %v", res)
	}
}

func TestKillCoreIntentRegexScopeStopsAtFirst(t *testing.T) {
	pol := map[string]any{"predicates": []any{killCorePermitA()}}
	intent := map[string]any{"verbs": []any{"a"}, "resourceScopes": []any{"*", "re:a", anlUndef}}
	res := anlIntentConformance(pol, intent, nil)
	want := "over-approximated (re: intent resource scope not enumerated soundly); cannot prove conformance"
	if res["conforms"] != false || res["approximate"] != true || res["reason"] != want {
		t.Fatalf("result: %v", res)
	}
}

func TestKillCoreFullIntervalIsUnbounded(t *testing.T) {
	if !math.IsInf(anlFullInterval.lo, -1) || !math.IsInf(anlFullInterval.hi, 1) {
		t.Fatalf("interval: %+v", anlFullInterval)
	}
}
