package pca

import (
	"strings"
	"testing"
)

func goalCardKillGoal(maxIdle any, holes []any) map[string]any {
	return map[string]any{
		"v": jnum(1), "principal": "p", "ontDigest": "o", "nlDigest": "n",
		"sources": []any{}, "grants": []any{}, "prohibits": []any{}, "bounds": []any{},
		"validity":   map[string]any{"notBefore": jnum(0), "notAfter": jnum(10), "maxIdle": maxIdle},
		"deleg":      map[string]any{"maxDepth": jnum(1), "narrowOnly": true, "mayTouch": []any{}},
		"escalateOn": []any{}, "wildcardAck": []any{}, "holes": holes,
	}
}

func goalCardKillLines(t *testing.T, g map[string]any) []string {
	t.Helper()
	r, err := GoalRenderCard(g)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range r["lines"].([]any) {
		out = append(out, l.(string))
	}
	return out
}

func TestGoalCardKillIdleBoundary(t *testing.T) {
	for want, idle := range map[string]any{"idle limit none": jnum(0), "idle limit 1 ms": jnum(1)} {
		var found bool
		for _, l := range goalCardKillLines(t, goalCardKillGoal(idle, []any{})) {
			if strings.HasPrefix(l, "VALID ") && strings.HasSuffix(l, want) {
				found = true
			}
		}
		if !found {
			t.Fatalf("maxIdle %v: no validity line ending %q", idle, want)
		}
	}
}

func TestGoalCardKillHoleAffects(t *testing.T) {
	hole := func(global bool) []any {
		return []any{map[string]any{"hid": "h", "q": "q", "domain": []any{}, "global": global, "affects": []any{"a"}}}
	}
	ls := goalCardKillLines(t, goalCardKillGoal(jnum(0), hole(true)))
	if last := ls[len(ls)-1]; !strings.HasSuffix(last, " affects everything") {
		t.Fatalf("global hole: %q", last)
	}
	ls = goalCardKillLines(t, goalCardKillGoal(jnum(0), hole(false)))
	if last := ls[len(ls)-1]; !strings.HasSuffix(last, ` affects ["a"]`) {
		t.Fatalf("scoped hole: %q", last)
	}
}
