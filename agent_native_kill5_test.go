package pca

import (
	"math"
	"reflect"
	"testing"
)

// p7xPanicJSON panics when it is turned into JSON, which is how a total function's recover path is reached.
type p7xPanicJSON struct{}

func (p7xPanicJSON) MarshalJSON() ([]byte, error) { panic("p7x") }

func p7xPanics(f func()) (panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	f()
	return false
}

func p7xLease(t *testing.T) map[string]any {
	t.Helper()
	l, err := GrantLease(map[string]any{"cap_id": "c", "holder": "h", "now": 1000.0, "ttl_ms": 60000.0})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestP7xAnJTurnsStructsIntoJSON(t *testing.T) {
	m, ok := anJ(RationaleCommitment{V: 1, ActionDigest: "a", Commitment: "c"}).(map[string]any)
	if !ok || m["action_digest"] != "a" || m["commitment"] != "c" {
		t.Errorf("a struct becomes its decoded JSON: %v", m)
	}
}

func TestP7xVerifyCautionTotal(t *testing.T) {
	if VerifyCaution(p7xPanicJSON{}, nil, nil) {
		t.Error("a claim that panics while it is read is refused")
	}
	claim := map[string]any{"action_digest": "\xed\xa0\x80", "caution": 0.5, "holder": "h", "sig": "x"}
	if VerifyCaution(claim, nil, nil) {
		t.Error("a claim that cannot be canonicalized is refused")
	}
}

func TestP7xCombineSignedCautionUnusableServerRisk(t *testing.T) {
	for _, r := range []float64{math.Inf(-1), math.Inf(1), math.NaN()} {
		if got := CombineSignedCaution(nil, "d", r, nil).EffectiveRisk; got != 1 {
			t.Errorf("an unusable server risk %v fails closed to 1, got %v", r, got)
		}
	}
	if got := CombineSignedCaution(nil, "d", 0.25, nil).EffectiveRisk; got != 0.25 {
		t.Errorf("a usable server risk stays: %v", got)
	}
}

func TestP7xCheckCautionMonotoneIgnoresInfinities(t *testing.T) {
	res := CheckCautionMonotone([]float64{0.5, 0.2, math.Inf(1), math.Inf(-1), math.NaN()})
	if !res.OK {
		t.Errorf("non-finite grid points are skipped: %v", res.Counterexample)
	}
}

func TestP7xBindRationaleDrawsItsOwnSalt(t *testing.T) {
	c, r, err := BindRationale(map[string]any{"verb": "x"}, "why", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Salt) != 43 || r.Rationale != "why" || c.Commitment == "" || c.V != 1 {
		t.Errorf("32 random bytes make a 43 character salt: %+v %+v", c, r)
	}
}

func TestP7xBindRationaleRefusesUncanonicalRationale(t *testing.T) {
	salt := k6xSalt()
	if _, _, err := BindRationale(map[string]any{"verb": "x"}, "\xed\xa0\x80", &salt); err == nil {
		t.Error("a rationale with a lone surrogate cannot be committed")
	}
}

func TestP7xAuditRationaleTotal(t *testing.T) {
	cm := map[string]any{"v": 1.0, "action_digest": "d", "commitment": "c"}
	res := AuditRationale(cm, p7xPanicJSON{}, nil, func(string, any) (bool, error) { return true, nil })
	if res.Verdict != "malformed" || res.Slashable {
		t.Errorf("an action that panics while it is read is malformed: %+v", res)
	}
}

func TestP7xToolSchemaCallSignatureNotCanonical(t *testing.T) {
	cv, err := ToolSchemaCaveat("t", map[string]any{"props": map[string]any{"x": map[string]any{"type": "string"}}})
	if err != nil {
		t.Fatal(err)
	}
	ok, why := EvaluateToolSchemaCall(cv, map[string]any{"tool": "t", "args": map[string]any{}, "toolSignature": "\xed\xa0\x80"})
	if ok || why != "evaluation error (fail closed)" {
		t.Errorf("a signature that cannot be hashed fails closed: %v %q", ok, why)
	}
}

func TestP7xPredicatesCaveatNotCanonicalizable(t *testing.T) {
	_, err := PredicatesCaveat(math.NaN())
	if err == nil || err.Error() != "predicatesCaveat: allow is not canonicalizable" {
		t.Errorf("%v", err)
	}
}

func TestP7xActionSpendUsdForeignCurrency(t *testing.T) {
	a := map[string]any{"action": map[string]any{"params": map[string]any{"amount": 5.0, "currency": "eur"}}}
	if usd, ok := ActionSpendUsd(a); ok || usd != 0 {
		t.Errorf("a foreign currency has no readable spend: %v %v", usd, ok)
	}
}

func TestP7xEvaluatorFailsClosed(t *testing.T) {
	ev := AgentNativeCaveatEvaluator
	spend := map[string]any{"action": map[string]any{"action": map[string]any{"params": map[string]any{"amount": 0.0}}}}
	if ev(map[string]any{"type": CaveatMaxSpend}, spend) {
		t.Error("max_spend without a limit is unsatisfied")
	}
	if ev(map[string]any{"type": CaveatExpires, "at": 5.0}, map[string]any{}) {
		t.Error("expires without a clock is unsatisfied")
	}
	if ev(map[string]any{"type": CaveatReversibilityMax, "class": "reversible"}, map[string]any{"now": 1.0}) {
		t.Error("a reversibility cap without the action's class is unsatisfied")
	}
	if !ev(map[string]any{"type": "budget_alloc", "limit": 5.0}, map[string]any{"now": 1.0}) {
		t.Error("a budget allocation with a limit holds")
	}
	if ev(map[string]any{"type": "budget_alloc", "limit": -1.0}, map[string]any{"now": 1.0}) {
		t.Error("a negative budget limit is unsatisfied")
	}
	if ev(p7xPanicJSON{}, map[string]any{"now": 1.0}) {
		t.Error("a caveat that panics while it is read is unsatisfied")
	}
}

func TestP7xAnSortedUniqueDropsDuplicates(t *testing.T) {
	if got := anSortedUnique([]string{"b", "a", "b", "a"}); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("%v", got)
	}
}

func TestP7xAnInterResCases(t *testing.T) {
	for _, c := range []struct {
		a, b, want string
		ok         bool
	}{
		{"abc", "abc", "abc", true},
		{"re:x", "*", "", false},
		{"*", "re:x", "", false},
		{"ab*", "cd", "", false},
		{"cd", "ab*", "", false},
		{"ab*", "abc", "abc", true},
	} {
		got, ok := anInterRes(c.a, c.b)
		if got != c.want || ok != c.ok {
			t.Errorf("anInterRes(%q,%q) = %q,%v want %q,%v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}

func TestP7xAnCollapseOnlyRegexes(t *testing.T) {
	got, ok := anCollapse([]string{"re:x"})
	if !ok || !reflect.DeepEqual(got, []string{"re:x"}) {
		t.Errorf("a regex-only list has no literal: %v %v", got, ok)
	}
}

func TestP7xAnScopeOfPredicateResourceNotString(t *testing.T) {
	if _, ok := anScopeOfPredicate(map[string]any{"verb": "x", "resource": 5.0}); ok {
		t.Error("a non-string resource is not a scope")
	}
}

func TestP7xAnScopeMatchesMalformedScopePanics(t *testing.T) {
	full := func() map[string]any {
		return map[string]any{"verbs": []any{"*"}, "resources": []any{"*"}, "where": []any{}}
	}
	if p7xPanics(func() { anScopeMatches(full(), "v", "r", nil) }) {
		t.Fatal("a well-formed scope does not panic")
	}
	for _, k := range []string{"verbs", "resources", "where"} {
		s := full()
		delete(s, k)
		if !p7xPanics(func() { anScopeMatches(s, "v", "r", nil) }) {
			t.Errorf("a scope without %s is malformed", k)
		}
	}
}

func TestP7xDescribeEnvelopeTotalAndPolicy(t *testing.T) {
	env := DescribeEnvelope(p7xPanicJSON{}, nil, nil, nil)
	if env["reason"] != "introspection error (fail closed)" || env["ok"] != false {
		t.Errorf("a chain that panics while it is read fails closed: %v", env)
	}
	chain := n8xChain(t, killFixGrant(t))
	if env := DescribeEnvelope(chain, nil, nil, map[string]any{"allowedSuites": []any{}}); env["ok"] != false {
		t.Errorf("an empty suite list allows no suite: %v", env["reason"])
	}
	if env := DescribeEnvelope(chain, nil, nil, nil); env["ok"] != true {
		t.Fatalf("the chain verifies: %v", env["reason"])
	}
}

func TestP7xDescribeEnvelopeHintFolds(t *testing.T) {
	cv := func(typ string, kv ...any) map[string]any {
		m := map[string]any{"type": typ}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	h := n8xHints(t, n8xDescribe(t, nil, killGrantCaveats(cv(CaveatNotBefore, "at", 10.0), cv(CaveatNotBefore, "at", 5.0))))
	if got := jsF(h["notBefore"]); got != 10 {
		t.Errorf("the latest not_before wins: %v", got)
	}
	h = n8xHints(t, n8xDescribe(t, nil, killGrantCaveats(cv(CaveatNotBefore, "at", -5.0))))
	if got := jsF(h["notBefore"]); got != -5 {
		t.Errorf("a single not_before is kept as it is: %v", got)
	}
	h = n8xHints(t, n8xDescribe(t, nil, killGrantCaveats(cv(CaveatDelegationDepth, "max", 3.0), cv(CaveatDelegationDepth, "max", 5.0))))
	if got := jsF(h["delegationDepthRemaining"]); got != 3 {
		t.Errorf("the tightest delegation depth wins: %v", got)
	}
}

func TestP7xDescribeEnvelopeToolSchemasStaysAList(t *testing.T) {
	env := n8xDescribe(t, nil)
	ts, ok := env["toolSchemas"].([]any)
	if !ok || ts == nil || len(ts) != 0 {
		t.Errorf("no tool_schema caveat leaves an empty list, not nil: %#v", env["toolSchemas"])
	}
}

func TestP7xEnvelopePermitsOneUnsatisfiable(t *testing.T) {
	if EnvelopePermits(n8xEnv("unsatisfiable", []any{"x"}), "v", "r", nil, nil) {
		t.Error("a single unsatisfiable caveat refuses")
	}
}

func TestP7xAnLeaseErrMalformedFields(t *testing.T) {
	if got := anLeaseErr(p7xLease(t)); got != "" {
		t.Fatalf("a granted lease is well formed: %q", got)
	}
	for _, k := range []string{"issued_at", "renewed_at", "ttl_ms", "expires_at"} {
		l := p7xLease(t)
		delete(l, k)
		if got := anLeaseErr(l); got != "malformed lease" {
			t.Errorf("a lease without %s: %q", k, got)
		}
	}
	for name, ttl := range map[string]float64{"zero": 0, "past the maximum": MaxLeaseTtlMs + 1} {
		l := p7xLease(t)
		l["ttl_ms"] = jsNumber(ttl)
		if got := anLeaseErr(l); got != "malformed lease" {
			t.Errorf("a ttl %s: %q", name, got)
		}
	}
}

func TestP7xRenewLeaseTotal(t *testing.T) {
	res := RenewCapabilityLease(p7xLease(t), p7xPanicJSON{}, 2000)
	if res.OK || res.Reason != "malformed heartbeat" {
		t.Errorf("a heartbeat that panics while it is read is malformed: %+v", res)
	}
}
