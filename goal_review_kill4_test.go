package pca

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func p3xSeed() []byte { return bytes.Repeat([]byte{7}, 32) }

func p3xTest(id any, answer string) map[string]any {
	return map[string]any{
		"id":     id,
		"act":    map[string]any{"verb": "v", "res": "r", "params": map[string]any{}},
		"hist":   map[string]any{"adms": []any{}},
		"answer": answer,
	}
}

func p3xApproveErr(t *testing.T, sub map[string]any, k *GoalReviewKernel) error {
	t.Helper()
	_, err := GoalApproveGoal(sub, p3xSeed(), map[string]any{"kernel": k, "now": jnum(1700000000000)})
	return err
}

func TestP3xGoalReviewSingleAnalyzerFindingRefuses(t *testing.T) {
	k := goalReviewStub("")
	k.Analyze = func(any) []any { return []any{"one finding"} }
	err := p3xApproveErr(t, grkSub(), k)
	if err == nil || !strings.Contains(err.Error(), "analyzer_error") {
		t.Fatalf("one analyzer finding must refuse: %v", err)
	}
}

func TestP3xGoalReviewTestsDigestFaultIsMalformedGoal(t *testing.T) {
	sub := grkSub()
	sub["tests"] = []any{p3xTest(jnum(1), "allow"), p3xTest(jnum(2), "allow")}
	err := p3xApproveErr(t, sub, goalReviewStub(""))
	if err == nil || !strings.Contains(err.Error(), "malformed_goal") {
		t.Fatalf("%v", err)
	}
}

func TestP3xGoalReviewAskAnswerExpectsEscalate(t *testing.T) {
	sub := grkSub()
	sub["tests"] = []any{p3xTest("t1", "ask")}
	k := goalReviewStub("")
	k.Decide = func(_, _, _, _ any) string { return "escalate" }
	if err := p3xApproveErr(t, sub, k); err != nil {
		t.Fatalf("an ask example is reproduced by an escalate decision: %v", err)
	}
	k.Decide = func(_, _, _, _ any) string { return "deny" }
	if err := p3xApproveErr(t, sub, k); err == nil || !strings.Contains(err.Error(), "tests_contradicted") {
		t.Fatalf("a deny decision contradicts an ask example: %v", err)
	}
}

func TestP3xGoalReviewApproveTtlBounds(t *testing.T) {
	const now = int64(1700000000000)
	sub := grkSub()
	k := goalReviewStub("")
	for name, ttl := range map[string]any{"fractional": 1.5, "zero": jnum(0), "negative": jnum(-5)} {
		_, err := GoalApproveGoal(sub, p3xSeed(), map[string]any{"kernel": k, "now": jnum(now), "ttlMs": ttl})
		if err == nil || !strings.Contains(err.Error(), "approveGoal: invalid time or ttl") {
			t.Errorf("%s ttl: %v", name, err)
		}
	}
	ap, err := GoalApproveGoal(sub, p3xSeed(), map[string]any{"kernel": k, "now": jnum(now), "ttlMs": jnum(1)})
	if err != nil {
		t.Fatalf("a one millisecond ttl: %v", err)
	}
	r := GoalLoadApprovedGoal(sub, ap, map[string]any{"kernel": k, "reviewers": []any{goalSignerId(p3xSeed())}, "now": jnum(now)})
	if r["ok"] != true {
		t.Fatalf("a one millisecond approval loads inside its window: %v", r)
	}
}

func TestP3xGoalReviewInvalidPolicyDigestIsMalformedApproval(t *testing.T) {
	const now = int64(1700000000000)
	sub := grkSub()
	k := goalReviewStub("")
	k.PolicyDigest = func(any) string { return "x" }
	ap, err := GoalApproveGoal(sub, p3xSeed(), map[string]any{"kernel": k, "now": jnum(now)})
	if err != nil {
		t.Fatal(err)
	}
	r := GoalLoadApprovedGoal(sub, ap, map[string]any{"kernel": k, "reviewers": []any{goalSignerId(p3xSeed())}, "now": jnum(now)})
	if r["ok"] != false || r["reason"] != "malformed_approval" {
		t.Fatalf("a policy digest that is not canonical cannot form the goal string: %v", r)
	}
}

func TestP3xGoalReviewDiffToTextIncompleteNotice(t *testing.T) {
	const notice = "!! The list of newly allowed actions is incomplete or unavailable: read every widening below."
	d := map[string]any{"newly_allowed": []any{}, "newly_allowed_complete": false, "changes": []any{}}
	if got := goalDiffToText(d); got != notice {
		t.Errorf("incomplete: %q", got)
	}
	d["newly_allowed_complete"] = true
	if got := goalDiffToText(d); got != "" {
		t.Errorf("complete: %q", got)
	}
	if got, err := GoalDiffToText(d); err != nil || got != "" {
		t.Errorf("exported complete: %q %v", got, err)
	}
	d["newly_allowed_complete"] = false
	if got, err := GoalDiffToText(d); err != nil || got != notice {
		t.Errorf("exported incomplete: %q %v", got, err)
	}
	if _, err := GoalDiffToText("x"); err == nil {
		t.Error("a non-object diff is refused")
	}
}

func TestP3xGoalReviewExportedWrappers(t *testing.T) {
	if _, err := GoalRenderPolicyCard("x", nil, nil); err == nil {
		t.Error("render of a non-goal")
	}
	card, err := GoalRenderPolicyCard(grkGoal(), nil, nil)
	if err != nil || card == nil {
		t.Fatalf("render: %v", err)
	}
	dig, err := GoalCardDigest(card)
	if err != nil || dig == "" || dig != goalCardDigest(card) {
		t.Errorf("digest: %q %v", dig, err)
	}
	if _, err := GoalCardDigest(map[string]any{"a": math.NaN()}); err == nil {
		t.Error("digest of a value with no canonical form")
	}
	txt, err := GoalCardToText(card)
	if err != nil || txt == "" || txt != goalCardToText(card) {
		t.Errorf("text: %q %v", txt, err)
	}
	if _, err := GoalDiffGoals("x", "y", nil, nil); err == nil {
		t.Error("diff of non-goals")
	}
	if d, err := GoalDiffGoals(grkGoal(), grkGoal(), nil, nil); err != nil || d == nil {
		t.Errorf("diff: %v", err)
	}
	if _, err := GoalApproveGoal(grkSub(), p3xSeed(), map[string]any{"now": jnum(1)}); err == nil {
		t.Error("approve without a kernel")
	}
}

func TestP3xGoalReviewSingleMemberKernelAnswer(t *testing.T) {
	k := &GoalReviewKernel{NewlyAllowed: func(_, _, _ any, _ int) map[string]any {
		return map[string]any{"witnesses": []any{"a"}}
	}}
	opts := map[string]any{"ontology": map[string]any{"x": jnum(1)}}
	d, err := GoalDiffGoals(grkGoal(), grkGoal(), k, opts)
	if err != nil {
		t.Fatal(err)
	}
	nw := d["newly_allowed"].([]any)
	if len(nw) != 1 || nw[0] != "a" || d["newly_allowed_complete"] != false {
		t.Fatalf("%v %v", nw, d["newly_allowed_complete"])
	}
}

func TestP3xGoalReviewSafeIntUpperBound(t *testing.T) {
	if !goalReviewSafeInt(float64(9007199254740991)) {
		t.Error("2^53-1 is a safe integer")
	}
	if goalReviewSafeInt(float64(9007199254740992)) {
		t.Error("2^53 is not")
	}
	if !goalReviewSafeInt(float64(-9007199254740991)) {
		t.Error("-(2^53-1) is a safe integer")
	}
}

func p3xRichGoal() map[string]any {
	g := grkGoal()
	g["prohibits"] = []any{map[string]any{"pid": "p1", "target": map[string]any{"k": "verb", "verb": "v"}, "cond": map[string]any{"k": "true"}}}
	g["bounds"] = []any{map[string]any{"bid": "b1"}}
	g["escalateOn"] = []any{map[string]any{"k": "true"}}
	g["holes"] = []any{map[string]any{"hid": "h"}}
	return g
}

func TestP3xGoalReviewCardLineCountIsExact(t *testing.T) {
	g := p3xRichGoal()
	tests := []any{p3xTest("t1", "allow")}
	limit := func(k string, n int64) map[string]any {
		return map[string]any{"allowHoles": true, "limits": map[string]any{k: jnum(n)}}
	}
	if _, err := GoalRenderPolicyCard(g, tests, limit("max_card_lines", 9)); err != nil {
		t.Fatalf("nine lines fit a cap of nine: %v", err)
	}
	re := grkErr(t, func() { goalRenderPolicyCard(g, tests, limit("max_card_lines", 8)) })
	if re.Code != "card_too_large" || !strings.Contains(re.Detail, "card lines") {
		t.Fatalf("%+v", re)
	}
}

func TestP3xGoalReviewListCaps(t *testing.T) {
	g := p3xRichGoal()
	for _, c := range []struct{ key, what string }{{"max_prohibits", "prohibitions"}, {"max_escalate_on", "escalation triggers"}} {
		opts := map[string]any{"allowHoles": true, "limits": map[string]any{c.key: jnum(0)}}
		re := grkErr(t, func() { goalRenderPolicyCard(g, nil, opts) })
		if re.Code != "card_too_large" || !strings.Contains(re.Detail, c.what) {
			t.Errorf("%s: %+v", c.key, re)
		}
	}
}

func TestP3xGoalReviewCardWithoutOntologyDigest(t *testing.T) {
	g := grkGoal()
	delete(g, "ontDigest")
	card, err := GoalRenderPolicyCard(g, nil, nil)
	if err != nil {
		t.Fatalf("a goal without an ontology digest still renders: %v", err)
	}
	if _, has := card["ontology_digest"]; has {
		t.Errorf("an undefined member is absent from the card: %v", card["ontology_digest"])
	}
}

func TestP3xGoalReviewTrueConjunctsAreDropped(t *testing.T) {
	x := map[string]any{"k": "p", "n": jnum(1)}
	res := map[string]any{"k": "exact", "id": "r"}
	o := map[string]any{"gid": "g", "verb": "v", "res": res, "cond": map[string]any{"k": "and", "a": x, "b": map[string]any{"k": "true"}}}
	n := map[string]any{"gid": "g", "verb": "v", "res": res, "cond": x}
	if got := goalReviewGrantDir(o, n); got != "narrow" {
		t.Errorf("a trailing true conjunct adds nothing: %s", got)
	}
	o2 := map[string]any{"gid": "g", "verb": "v", "res": res, "cond": map[string]any{"k": "true"}}
	if got := goalReviewGrantDir(o2, n); got != "narrow" {
		t.Errorf("true is the empty conjunction: %s", got)
	}
}

func TestP3xGoalReviewKeysAreDistinct(t *testing.T) {
	ids := []any{
		"a", "b", "", nil, true, false, jnum(0), jnum(1), math.NaN(), math.Inf(1), anlUndef,
		map[string]any{"a": jnum(1)}, map[string]any{"a": jnum(2)}, []any{},
	}
	seen := map[string]int{}
	for i, id := range ids {
		k := goalReviewKey(id)
		if j, dup := seen[k]; dup {
			t.Errorf("ids %d and %d share the key %q", j, i, k)
		}
		seen[k] = i
	}
}

func TestP3xGoalReviewEffectClassProhibitionText(t *testing.T) {
	nxt := grkGoal()
	nxt["prohibits"] = []any{map[string]any{
		"pid":    "p2",
		"target": map[string]any{"k": "effect", "cls": "x"},
		"res":    map[string]any{"k": "exact", "id": "r"},
		"cond":   map[string]any{"k": "true"},
	}}
	d, err := GoalDiffGoals(grkGoal(), nxt, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range d["changes"].([]any) {
		m := c.(map[string]any)
		if m["kind"] == "prohibit" {
			if txt, _ := m["text"].(string); !strings.Contains(txt, `prohibition "p2": effect class "x" on `) {
				t.Fatalf("%q", txt)
			}
			return
		}
	}
	t.Fatal("no prohibit change")
}
