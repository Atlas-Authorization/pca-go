package pca

import "testing"

func TestPcactnCheapClaimsAcceptsTheLargestSafeClock(t *testing.T) {
	const top = float64(9007199254740991)
	p := map[string]any{"aud": "rs", "iat": top - 1000, "exp": top}
	if c, r := PcactnCheapClaims(p, "rs", top); c != "" || r != "" {
		t.Fatalf("the largest safe epoch-ms clock is a safe clock: %q %q", c, r)
	}
	if c, _ := PcactnCheapClaims(p, "rs", top+2); c != "validity" {
		t.Fatalf("a clock past 2^53-1 is refused: %q", c)
	}
}

func TestAgentCaveatContextWithoutAnAction(t *testing.T) {
	out := AgentCaveatContext(map[string]any{"x": 1, "action": "smuggled", "toolCall": "smuggled"}, nil)
	a, ok := out["action"].(map[string]any)
	if !ok || a == nil || len(a) != 0 {
		t.Fatalf("a missing action is an empty object, got %#v", out["action"])
	}
	if out["x"] != 1 {
		t.Fatal("base members stay")
	}
	tc, _ := out["toolCall"].(map[string]any)
	if tc["tool"] != "" {
		t.Fatalf("toolCall %#v", out["toolCall"])
	}
}

func TestResolveReversibilityClassRefusals(t *testing.T) {
	plan := []any{map[string]any{"id": "n1", "reversibility_class": "r1"}, map[string]any{"id": "n2"}}
	act := map[string]any{"action": map[string]any{"verb": "v"}}
	if c, ok := ResolveReversibilityClass(act, plan, nil); ok || c != nil {
		t.Fatalf("no node named: %v %v", c, ok)
	}
	if c, ok := ResolveReversibilityClass(act, plan, "zz"); ok || c != nil {
		t.Fatalf("unknown node: %v %v", c, ok)
	}
	if c, ok := ResolveReversibilityClass(act, plan, "n2"); ok || c != nil {
		t.Fatalf("node without a class: %v %v", c, ok)
	}
	if c, ok := ResolveReversibilityClass(act, plan, "n1"); !ok || c != "r1" {
		t.Fatalf("node class: %v %v", c, ok)
	}
	own := map[string]any{"action": map[string]any{"verb": "v", "reversibility_class": "mine"}}
	if c, ok := ResolveReversibilityClass(own, plan, "n1"); !ok || c != "mine" {
		t.Fatalf("own class wins: %v %v", c, ok)
	}
}

func collectReason(rules any) string {
	r := CollectObligations(rules, map[string]any{})
	if r["ok"] == true {
		return ""
	}
	return r["reason"].(string)
}

func collectRule(obs any) []any {
	return []any{map[string]any{"id": "r", "when": map[string]any{"all_of": []any{}}, "obligations": obs}}
}

func TestCollectObligationsRuleListErrors(t *testing.T) {
	if got := collectReason(collectRule("x")); got != "obligation rule 'r': obligations must be an array" {
		t.Fatalf("non-array: %q", got)
	}
	many := func(n int) []any {
		var l []any
		for i := 0; i < n; i++ {
			l = append(l, map[string]any{"kind": "log", "due": float64(i)})
		}
		return l
	}
	if got := collectReason(collectRule(many(16))); got != "" {
		t.Fatalf("exactly %d obligations are allowed: %q", MaxObligations, got)
	}
	if got := collectReason(collectRule(many(17))); got != "obligation rule 'r': more than 16 obligations" {
		t.Fatalf("17: %q", got)
	}
	dup := []any{map[string]any{"kind": "log", "due": 1.0}, map[string]any{"kind": "log", "due": 1.0}}
	if got := collectReason(collectRule(dup)); got != "obligation rule 'r': obligations[1] duplicates an earlier obligation" {
		t.Fatalf("duplicate: %q", got)
	}
}
