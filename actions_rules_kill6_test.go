package pca

import (
	"strings"
	"testing"
)

func k15xCurrencies(n int) map[string]any {
	m := map[string]any{}
	for i := 0; i < n; i++ {
		m[string([]byte{'A', 'A' + byte(i/26), 'A' + byte(i%26)})] = "1.00"
	}
	return m
}

func TestActionsRulesK15xCurrencyMapHoldsAtMostThirtyTwo(t *testing.T) {
	d := l7zRbDef()
	if len(k15xCurrencies(32)) != 32 {
		t.Fatal("fixture: 32 distinct codes")
	}
	if e := ActionBusinessRulesError(d, map[string]any{"amount": map[string]any{"max": k15xCurrencies(32)}}); e != "" {
		t.Errorf("32 currencies are allowed: %q", e)
	}
	want := "rules.amount.max: a map of 1..32 currencies to amounts"
	if e := ActionBusinessRulesError(d, map[string]any{"amount": map[string]any{"max": k15xCurrencies(33)}}); e != want {
		t.Errorf("33 currencies: %q", e)
	}
}

func k15xLintDef(min float64) map[string]any {
	d := l7zRbDef()
	d["params"].(map[string]any)["amt"].(map[string]any)["min"] = min
	return d
}

func TestActionsRulesK15xLintCeilingEqualToTheMinimumIsFine(t *testing.T) {
	rules := map[string]any{"amount": map[string]any{"max": map[string]any{"USD": "10.00"}}}
	if out := ActionLintBusinessRules(k15xLintDef(1000), rules); len(out) != 0 {
		t.Fatalf("a ceiling equal to the minimum leaves the minimum callable: %v", out)
	}
	out := ActionLintBusinessRules(k15xLintDef(1001), rules)
	if len(out) != 1 {
		t.Fatalf("a ceiling below the minimum: %v", out)
	}
	f := out[0].(map[string]any)
	if f["rule"] != "LR-002" || f["severity"] != "error" || !strings.Contains(f["message"].(string), "is below the parameter's minimum") {
		t.Fatalf("%v", f)
	}
}

func TestActionsRulesK15xLintNamesWhoTheDuplicateRateLimitIsPer(t *testing.T) {
	rules := map[string]any{"rate": []any{
		map[string]any{"max": 5.0, "per": "hour", "by": "org"},
		map[string]any{"max": 3.0, "per": "hour", "by": "org"},
	}}
	out := ActionLintBusinessRules(l7zRbDef(), rules)
	if len(out) != 1 {
		t.Fatalf("%v", out)
	}
	f := out[0].(map[string]any)
	if f["rule"] != "LR-003" || f["message"] != "rules.rate: two limits per hour per org; only the lower (3) matters" {
		t.Fatalf("%v", f)
	}
}

func TestActionsRulesK15xDiffAtSignedDomainIsNotCoveredByItsPrefix(t *testing.T) {
	prev := map[string]any{"recipients": map[string]any{"param": "to", "domains": []any{"a"}}}
	next := map[string]any{"recipients": map[string]any{"param": "to", "domains": []any{"a@b"}}}
	if res := l13RbDiffClass(t, prev, next); res["class"] != "incomparable" {
		t.Errorf("an entry that starts with @ is matched whole, never by a host split out of it: %v", res)
	}
}

func TestActionsRulesK15xSignReviewRefusesABadSeed(t *testing.T) {
	b := map[string]any{"verb": "pay.send", "def_digest": "d", "rules_digest": "r", "reviewer_kid": "k", "ts": 1.0}
	out, err := ActionSignRulesReview(b, make([]byte, 31))
	if err == nil || out != nil || err.Error() != "an Ed25519 seed is 32 bytes" {
		t.Fatalf("%v %v", out, err)
	}
}
