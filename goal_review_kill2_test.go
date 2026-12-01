package pca

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestN6vGoalReviewSafeIntRefusesBool(t *testing.T) {
	if goalReviewSafeInt(true) || goalReviewSafeInt(false) {
		t.Error("a boolean is not a safe integer")
	}
	if !goalReviewSafeInt(jnum(5)) {
		t.Error("5 is a safe integer")
	}
}

func TestN6vGoalReviewReqMessages(t *testing.T) {
	_, err := anlTry(func() any { return goalReviewReq("x", "k") })
	if err == nil || err.Error() != "not an object (reading 'k')" {
		t.Errorf("a non-object: %v", err)
	}
	_, err = anlTry(func() any { return goalReviewReq(map[string]any{"a": 1}, "k") })
	if err == nil || err.Error() != "missing member 'k'" {
		t.Errorf("a missing member: %v", err)
	}
}

func TestN6vGoalReviewLeGeStrings(t *testing.T) {
	if !goalReviewLe("a", "b") || goalReviewLe("b", "a") || !goalReviewLe("a", "a") {
		t.Error("string <= compares by code unit")
	}
	if !goalReviewGe("b", "a") || goalReviewGe("a", "b") || !goalReviewGe("a", "a") {
		t.Error("string >= compares by code unit")
	}
}

func TestN6vGoalReviewUnacknowledgedWithoutAckList(t *testing.T) {
	w := grkGoal()
	w["grants"] = []any{map[string]any{"gid": "g1", "verb": "v", "res": map[string]any{"k": "any", "reason": "r"}, "cond": map[string]any{"k": "true"}}}
	delete(w, "wildcardAck")
	re := grkErr(t, func() { goalRenderPolicyCard(w, nil, nil) })
	if re.Code != "wildcard_unacknowledged" {
		t.Fatalf("%+v", re)
	}
}

func n6vLineSeverity(t *testing.T, card map[string]any, id string) string {
	t.Helper()
	for _, l := range card["lines"].([]any) {
		m := l.(map[string]any)
		if m["id"] == id {
			return m["severity"].(string)
		}
	}
	t.Fatalf("no line %q", id)
	return ""
}

func TestN6vGoalReviewDelegationSeverity(t *testing.T) {
	g := grkGoal()
	card, err := GoalRenderPolicyCard(g, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := n6vLineSeverity(t, card, "delegation"); got != "info" {
		t.Errorf("narrow-only delegation: %s", got)
	}
	g["deleg"] = map[string]any{"maxDepth": jnum(1), "narrowOnly": false, "mayTouch": []any{}}
	card, err = GoalRenderPolicyCard(g, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := n6vLineSeverity(t, card, "delegation"); got != "red" {
		t.Errorf("delegation that may widen: %s", got)
	}
}

func TestN6vGoalReviewExampleWithoutHistory(t *testing.T) {
	ex := map[string]any{"id": "t1", "act": map[string]any{"verb": "v", "res": "r", "params": map[string]any{}}, "answer": "allow"}
	_, err := GoalRenderPolicyCard(grkGoal(), []any{ex}, nil)
	if err == nil || err.Error() != "adms has no length" {
		t.Fatalf("%v", err)
	}
}

func TestN6vGoalReviewDirectionsNeutral(t *testing.T) {
	g := map[string]any{"gid": "a", "verb": "v", "res": map[string]any{"k": "any"}, "cond": map[string]any{"k": "true"}}
	if got := goalReviewGrantDir(g, g); got != "neutral" {
		t.Errorf("grant: %s", got)
	}
	p := map[string]any{"pid": "a", "target": map[string]any{"k": "verb", "verb": "v"}, "cond": map[string]any{"k": "true"}}
	if got := goalReviewProhibitDir(p, p); got != "neutral" {
		t.Errorf("prohibit: %s", got)
	}
	b := map[string]any{"bid": "b", "agg": "sum", "cap": map[string]any{"u": map[string]any{"k": "count"}, "n": jnum(3)}}
	if got := goalReviewBoundDir(b, b); got != "neutral" {
		t.Errorf("bound: %s", got)
	}
	if got := goalReviewBoundDir("x", "x"); got != "neutral" {
		t.Errorf("identical non-object bounds are neutral without being read: %s", got)
	}
	v := grkValidity(10, 100, 50)
	if got := goalReviewValidityDir(v, v); got != "neutral" {
		t.Errorf("validity: %s", got)
	}
	d := grkDeleg(1, true, "a")
	if got := goalReviewDelegationDir(d, d); got != "neutral" {
		t.Errorf("delegation: %s", got)
	}
}

func TestN6vGoalReviewDelegationDepthAndFlags(t *testing.T) {
	for _, c := range []struct {
		name string
		o, n map[string]any
		want string
	}{
		{"deeper, same touch, narrow-only", grkDeleg(1, true, "a"), grkDeleg(2, true, "a"), "widen"},
		{"deeper, unrelated touch", grkDeleg(1, true, "a"), grkDeleg(2, true, "b"), "unknown"},
		{"shallower, unrelated touch", grkDeleg(2, true, "a"), grkDeleg(1, true, "b"), "unknown"},
		{"shallower, wider touch, old narrow-only", grkDeleg(2, true, "a"), grkDeleg(1, true, "a", "b"), "unknown"},
		{"shallower, same touch", grkDeleg(2, true, "a"), grkDeleg(1, true, "a"), "narrow"},
		{"shallower, narrow-only dropped", grkDeleg(2, true, "a"), grkDeleg(1, false, "a"), "unknown"},
	} {
		if got := goalReviewDelegationDir(c.o, c.n); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

func TestN6vGoalReviewWitnessCompleteNeedsKernel(t *testing.T) {
	k := &GoalReviewKernel{NewlyAllowed: func(_, _, _ any, _ int) map[string]any {
		return map[string]any{"witnesses": []any{"a"}, "complete": false}
	}}
	opts := map[string]any{"ontology": map[string]any{"x": jnum(1)}}
	d, err := GoalDiffGoals(grkGoal(), grkGoal(), k, opts)
	if err != nil {
		t.Fatal(err)
	}
	if d["newly_allowed_complete"] != false {
		t.Fatalf("an incomplete kernel answer stays incomplete: %v", d["newly_allowed_complete"])
	}
}

func TestN6vGoalReviewApproveWithoutAnalyzer(t *testing.T) {
	k := goalReviewStub("")
	k.Analyze = nil
	if _, err := GoalApproveGoal(grkSub(), bytes.Repeat([]byte{7}, 32), map[string]any{"kernel": k, "now": jnum(1700000000000)}); err != nil {
		t.Fatalf("an analyzer is optional: %v", err)
	}
}

func TestN6vGoalReviewApproveNeedsKernel(t *testing.T) {
	_, err := GoalApproveGoal(grkSub(), bytes.Repeat([]byte{7}, 32), map[string]any{"now": jnum(1700000000000)})
	if err == nil || !strings.Contains(err.Error(), "a review kernel is required") {
		t.Fatalf("%v", err)
	}
}

func TestN6vGoalReviewLoadDefaultsToNowAndNeedsKernel(t *testing.T) {
	sub := grkSub()
	ap, _, pub := grkApprove(t, sub, map[string]any{"now": jnum(time.Now().UnixMilli() - 1000)})
	r := GoalLoadApprovedGoal(sub, ap, map[string]any{"kernel": goalReviewStub(""), "reviewers": []any{pub}})
	if r["ok"] != true {
		t.Fatalf("with no clock given the load uses the current time: %v", r)
	}
	r = GoalLoadApprovedGoal(sub, ap, map[string]any{"reviewers": []any{pub}})
	if r["ok"] != false || r["reason"] != "malformed_approval" {
		t.Fatalf("without a kernel: %v", r)
	}
}
