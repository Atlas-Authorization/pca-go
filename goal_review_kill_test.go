package pca

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func grkGoal() map[string]any {
	return map[string]any{
		"v": jnum(1), "principal": "p", "ontDigest": "o", "nlDigest": goalNlDigest("do it"),
		"sources": []any{},
		"grants": []any{map[string]any{"gid": "g1", "verb": "v", "res": map[string]any{"k": "exact", "id": "r"}, "cond": map[string]any{"k": "true"}}},
		"prohibits": []any{}, "bounds": []any{},
		"validity":   map[string]any{"notBefore": jnum(0), "notAfter": jnum(10), "maxIdle": jnum(0)},
		"deleg":      map[string]any{"maxDepth": jnum(1), "narrowOnly": true, "mayTouch": []any{}},
		"escalateOn": []any{}, "wildcardAck": []any{}, "holes": []any{},
	}
}

func grkSub() map[string]any {
	return map[string]any{"goal": grkGoal(), "ontology": map[string]any{"x": jnum(1)}, "instruction": "do it", "model_set": []any{"m1"}}
}

func grkLimits(k string, n int64) map[string]any {
	return map[string]any{"limits": map[string]any{k: jnum(n)}}
}

// grkErr runs f and returns the review refusal it panics with (nil if it returns, or panics otherwise).
func grkErr(t *testing.T, f func()) *GoalReviewError {
	t.Helper()
	_, err := anlTry(func() any { f(); return nil })
	var re *GoalReviewError
	if !errors.As(err, &re) {
		t.Fatalf("want a goal review refusal, got %v", err)
	}
	return re
}

func TestGoalReviewKillErrorString(t *testing.T) {
	if got := (&GoalReviewError{Code: "c", Detail: "d"}).Error(); got != "goal review: c: d" {
		t.Fatalf("%q", got)
	}
}

func TestGoalReviewKillReqMissingMember(t *testing.T) {
	card := map[string]any{"lines": []any{map[string]any{"text": "x"}}}
	if _, err := GoalCardToText(card); err == nil || !strings.Contains(err.Error(), "missing member 'severity'") {
		t.Fatalf("a line without severity must be refused: %v", err)
	}
}

func TestGoalReviewKillHashRefusesNonCanonical(t *testing.T) {
	if _, err := anlTry(func() any { return goalReviewHash(map[string]any{"a": math.NaN()}) }); err == nil {
		t.Fatal("a value with no canonical form was hashed")
	}
	re := grkErr(t, func() { goalReviewJSON(math.Inf(1)) })
	if re.Code != "unrenderable" {
		t.Fatalf("%s", re.Code)
	}
}

func TestGoalReviewKillCardCaps(t *testing.T) {
	g := grkGoal()
	g["bounds"] = []any{map[string]any{"bid": "b1"}}
	re := grkErr(t, func() { goalRenderPolicyCard(g, nil, grkLimits("max_bounds", 0)) })
	if re.Code != "card_too_large" || !strings.Contains(re.Detail, "bounds") {
		t.Fatalf("%+v", re)
	}
	// the card-line pre-check counts the three fixed lines plus every clause; it runs before the wildcard check
	w := grkGoal()
	w["grants"] = []any{map[string]any{"gid": "g1", "verb": "v", "res": map[string]any{"k": "any", "reason": "r"}, "cond": map[string]any{"k": "true"}}}
	re = grkErr(t, func() { goalRenderPolicyCard(w, nil, grkLimits("max_card_lines", 3)) })
	if re.Code != "card_too_large" {
		t.Fatalf("%+v", re)
	}
	re = grkErr(t, func() { goalRenderPolicyCard(w, nil, nil) })
	if re.Code != "wildcard_unacknowledged" {
		t.Fatalf("%+v", re)
	}
}

func TestGoalReviewKillOneHoleRefused(t *testing.T) {
	g := grkGoal()
	g["holes"] = []any{map[string]any{"hid": "h", "q": "q", "domain": []any{}, "global": true, "affects": []any{"a"}}}
	re := grkErr(t, func() { goalRenderPolicyCard(g, nil, nil) })
	if re.Code != "holes" {
		t.Fatalf("%+v", re)
	}
	if _, err := GoalRenderPolicyCard(g, nil, map[string]any{"allowHoles": true}); err != nil {
		t.Fatal(err)
	}
}

func TestGoalReviewKillProhibitWithoutRes(t *testing.T) {
	g := grkGoal()
	g["prohibits"] = []any{map[string]any{"pid": "p1", "target": map[string]any{"k": "verb", "verb": "v"}, "cond": map[string]any{"k": "true"}}}
	card, err := GoalRenderPolicyCard(g, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range card["lines"].([]any) {
		m := l.(map[string]any)
		if m["id"] == "p1" {
			if m["severity"] != "info" || m["text"] != `{"cond":{"k":"true"},"pid":"p1","target":{"k":"verb","verb":"v"}}` {
				t.Fatalf("%v", m)
			}
			return
		}
	}
	t.Fatal("no prohibit line")
}

func TestGoalReviewKillBoundDirNonObject(t *testing.T) {
	_, err := anlTry(func() any { return goalReviewBoundDir("x", "y") })
	if err == nil || err.Error() != "bound is not an object" {
		t.Fatalf("%v", err)
	}
}

func grkValidity(nb, na, mi int64) map[string]any {
	return map[string]any{"notBefore": jnum(nb), "notAfter": jnum(na), "maxIdle": jnum(mi)}
}

func TestGoalReviewKillValidityDirections(t *testing.T) {
	o := grkValidity(10, 100, 50)
	for _, c := range []struct {
		n    map[string]any
		want string
	}{
		{grkValidity(20, 90, 40), "narrow"},
		{grkValidity(20, 200, 40), "unknown"},
		{grkValidity(20, 90, 60), "unknown"},
		{grkValidity(5, 150, 60), "widen"},
		{grkValidity(5, 50, 60), "unknown"},
		{grkValidity(5, 150, 40), "unknown"},
	} {
		if got := goalReviewValidityDir(o, c.n); got != c.want {
			t.Errorf("%v: got %s want %s", c.n, got, c.want)
		}
	}
}

func grkDeleg(depth int64, narrowOnly bool, touch ...any) map[string]any {
	return map[string]any{"maxDepth": jnum(depth), "narrowOnly": narrowOnly, "mayTouch": append([]any{}, touch...)}
}

func TestGoalReviewKillDelegationDirections(t *testing.T) {
	for _, c := range []struct {
		name string
		o, n map[string]any
		want string
	}{
		{"subset narrows", grkDeleg(1, true, "a", "b"), grkDeleg(1, true, "a"), "narrow"},
		{"superset widens", grkDeleg(1, true, "a"), grkDeleg(1, true, "a", "b"), "widen"},
		{"superset, narrowOnly dropped", grkDeleg(1, false, "a"), grkDeleg(1, true, "a", "b"), "unknown"},
		{"empty subset narrows", grkDeleg(1, true, "a"), grkDeleg(1, true), "narrow"},
	} {
		if got := goalReviewDelegationDir(c.o, c.n); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

func TestGoalReviewKillWitnessCap(t *testing.T) {
	k := &GoalReviewKernel{NewlyAllowed: func(_, _, _ any, _ int) map[string]any {
		return map[string]any{"witnesses": []any{"a", "b", "c"}, "complete": true}
	}}
	opts := map[string]any{"ontology": map[string]any{"x": jnum(1)}, "limits": map[string]any{"max_witnesses": jnum(2)}}
	d, err := GoalDiffGoals(grkGoal(), grkGoal(), k, opts)
	if err != nil {
		t.Fatal(err)
	}
	nw := d["newly_allowed"].([]any)
	if len(nw) != 2 || nw[0] != "a" || nw[1] != "b" || d["newly_allowed_complete"] != false {
		t.Fatalf("%v %v", nw, d["newly_allowed_complete"])
	}
}

func grkApprove(t *testing.T, sub map[string]any, opts map[string]any) (map[string]any, map[string]any, string) {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, 32)
	opts["kernel"] = goalReviewStub("")
	ap, err := GoalApproveGoal(sub, seed, opts)
	if err != nil {
		t.Fatal(err)
	}
	return ap, opts, goalSignerId(seed)
}

func TestGoalReviewKillApproveDefaultsClock(t *testing.T) {
	before := time.Now().UnixMilli()
	ap, _, _ := grkApprove(t, grkSub(), map[string]any{})
	at, _ := jsNum(ap["approved_at"])
	if int64(at) < before || int64(at) > time.Now().UnixMilli() {
		t.Fatalf("approved_at %v", at)
	}
}

func TestGoalReviewKillLoadApproved(t *testing.T) {
	const now = int64(1700000000000)
	sub := grkSub()
	ap, _, pub := grkApprove(t, sub, map[string]any{"now": jnum(now)})
	load := func(a map[string]any, reviewers []any) map[string]any {
		return GoalLoadApprovedGoal(sub, a, map[string]any{"kernel": goalReviewStub(""), "reviewers": reviewers, "now": jnum(now + 1000)})
	}
	if r := load(ap, []any{pub}); r["ok"] != true {
		t.Fatalf("a valid approval was refused: %v", r)
	}
	// the pinned-reviewer search stops at the first match: a later null entry is never read
	if r := load(ap, []any{pub, nil}); r["ok"] != true {
		t.Fatalf("a null pin after the match: %v", r)
	}
	zero := anlCopy(ap)
	zero["expires_at"] = ap["approved_at"]
	if r := load(zero, []any{pub}); r["reason"] != "ttl_too_long" {
		t.Fatalf("a zero-length approval: %v", r)
	}
	if r := GoalLoadApprovedGoal(sub, ap, "not an object"); r["ok"] != false || r["reason"] != "malformed_approval" {
		t.Fatalf("%v", r)
	}
}

func TestGoalReviewKillTestsUseTheirOwnRels(t *testing.T) {
	const now = int64(1700000000000)
	sub := grkSub()
	rels := []any{"r1"}
	sub["tests"] = []any{map[string]any{"id": "t1", "act": map[string]any{"verb": "v", "res": "r", "params": map[string]any{}},
		"hist": map[string]any{"adms": []any{}}, "answer": "allow", "rels": rels}}
	var seen any
	k := goalReviewStub("")
	k.Decide = func(_, ont, _, _ any) string {
		seen = ont.(map[string]any)["rels"]
		return "allow"
	}
	if _, err := GoalApproveGoal(sub, bytes.Repeat([]byte{7}, 32), map[string]any{"kernel": k, "now": jnum(now)}); err != nil {
		t.Fatal(err)
	}
	if got, ok := seen.([]any); !ok || len(got) != 1 || got[0] != "r1" {
		t.Fatalf("Decide saw %v", seen)
	}
}
