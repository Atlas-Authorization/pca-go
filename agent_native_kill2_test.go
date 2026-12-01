package pca

import (
	"math"
	"strings"
	"testing"
)

// More mutation kills for agent_native.go: DescribeEnvelope over signed chains, EnvelopePermits, leases and the rate caveat.

func n8xChain(t *testing.T, g *killGrant) []any {
	t.Helper()
	n, err := NormalizeJSON([]any{g.Grant})
	if err != nil {
		t.Fatal(err)
	}
	return n.([]any)
}

func n8xDescribe(t *testing.T, now *float64, opts ...killGrantOpt) map[string]any {
	t.Helper()
	g := killFixGrant(t, opts...)
	return DescribeEnvelope(n8xChain(t, g), now, nil, nil)
}

func n8xHints(t *testing.T, env map[string]any) map[string]any {
	t.Helper()
	if env["ok"] != true {
		t.Fatalf("the chain verifies: %v", env)
	}
	h, _ := env["remainingBudgetHints"].(map[string]any)
	if h == nil {
		t.Fatalf("no hints: %v", env)
	}
	return h
}

func n8xUnsat(env map[string]any) string {
	var out []string
	l, _ := env["unsatisfiable"].([]any)
	for _, x := range l {
		out = append(out, x.(string))
	}
	return strings.Join(out, ",")
}

func TestN8xDescribeEnvelopeFoldsTheTightestHints(t *testing.T) {
	cv := func(typ string, kv ...any) map[string]any {
		m := map[string]any{"type": typ}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	h := n8xHints(t, n8xDescribe(t, nil, killGrantCaveats(
		cv(CaveatExpires, "at", 1000.0), cv(CaveatExpires, "at", 2000.0),
		cv("budget_alloc", "limit", 5.0), cv("budget_alloc", "limit", 10.0),
		cv(CaveatMaxSpend, "usd", 5.0), cv(CaveatMaxSpend, "usd", 10.0),
		cv(CaveatRate, "max", 2.0, "per_secs", 1.0), cv(CaveatRate, "max", 4.0, "per_secs", 2.0),
	)))
	for k, want := range map[string]float64{"expiresAt": 1000, "budgetAlloc": 5, "maxSpendUsd": 5} {
		if got := jsF(h[k]); got != want {
			t.Fatalf("%s = %v, want %v", k, got, want)
		}
	}
	r, _ := h["maxRate"].(map[string]any)
	if jsF(r["max"]) != 2 || jsF(r["per_secs"]) != 1 {
		t.Fatalf("an equal rate with a larger max does not replace the first: %v", r)
	}
	h = n8xHints(t, n8xDescribe(t, nil, killGrantCaveats(cv(CaveatRate, "max", 2.0, "per_secs", 1.0), cv(CaveatRate, "max", 1.0, "per_secs", 1.0))))
	if r, _ := h["maxRate"].(map[string]any); jsF(r["max"]) != 1 {
		t.Fatalf("a tighter rate replaces: %v", r)
	}
}

func TestN8xDescribeEnvelopeReversibilityMaxIsTheClassName(t *testing.T) {
	// the class name is found by scanning a map: repeat so an unordered scan cannot pass by luck
	for i := 0; i < 60; i++ {
		h := n8xHints(t, n8xDescribe(t, nil, killGrantCaveats(map[string]any{"type": CaveatReversibilityMax, "class": "rate_limited"})))
		if h["reversibilityMax"] != "rate_limited" {
			t.Fatalf("round %d: %v", i, h["reversibilityMax"])
		}
	}
}

func TestN8xDescribeEnvelopeExpiresIn(t *testing.T) {
	exp := map[string]any{"type": CaveatExpires, "at": 1000.0}
	now := 400.0
	if h := n8xHints(t, n8xDescribe(t, &now, killGrantCaveats(exp))); jsF(h["expiresIn"]) != 600 {
		t.Fatalf("%v", h["expiresIn"])
	}
	for _, bad := range []float64{math.Inf(-1), math.Inf(1), math.NaN()} {
		b := bad
		if h := n8xHints(t, n8xDescribe(t, &b, killGrantCaveats(exp))); h["expiresIn"] != nil {
			t.Fatalf("a non-finite clock gives no expiresIn: %v", h["expiresIn"])
		}
	}
}

func TestN8xDescribeEnvelopeUnsatisfiableCaveats(t *testing.T) {
	if got := n8xUnsat(n8xDescribe(t, nil, killGrantCaveats("x"))); got != "<malformed>" {
		t.Fatalf("a caveat that is not an object: %q", got)
	}
	if got := n8xUnsat(n8xDescribe(t, nil, killGrantCaveats(map[string]any{"type": "envelope"}))); got != "envelope" {
		t.Fatalf("a second envelope: %q", got)
	}
	good, err := ToolSchemaCaveat("t", map[string]any{"props": map[string]any{"x": map[string]any{"type": "string"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := n8xUnsat(n8xDescribe(t, nil, killGrantCaveats(good))); got != "" {
		t.Fatalf("a consistent tool_schema caveat is satisfiable: %q", got)
	}
	badBinding := copyMap(good)
	badBinding["binding_digest"] = killFixDigest("other")
	if got := n8xUnsat(n8xDescribe(t, nil, killGrantCaveats(badBinding))); got != "tool_schema" {
		t.Fatalf("a binding digest that does not match: %q", got)
	}
	// an invalid schema whose digests still match is not consistent
	schema := map[string]any{"props": "oops"}
	if ValidateArgSchema(schema) == "" {
		t.Fatal("the schema must be invalid")
	}
	inv := map[string]any{"type": CaveatToolSchema, "tool": "t", "signature_digest": "sd", "schema": schema}
	var err2 error
	if inv["schema_digest"], err2 = HashCanonical(schema); err2 != nil {
		t.Fatal(err2)
	}
	if inv["binding_digest"], err2 = anBinding("t", "sd", schema); err2 != nil {
		t.Fatal(err2)
	}
	if got := n8xUnsat(n8xDescribe(t, nil, killGrantCaveats(inv))); got != "tool_schema" {
		t.Fatalf("an invalid schema: %q", got)
	}
}

func TestN8xDescribeEnvelopeMalformedPredicatesKeepTheRest(t *testing.T) {
	env := n8xDescribe(t, nil, killGrantPredicates("bad", map[string]any{"verb": "refund", "resource": "re:^orders/[0-9]+$"}))
	if got := n8xUnsat(env); got != "envelope.predicates" {
		t.Fatalf("%q", got)
	}
	opaque, _ := env["opaqueResourceConstraints"].([]any)
	if len(opaque) != 1 || opaque[0] != "re:^orders/[0-9]+$" {
		t.Fatalf("the predicates after a malformed one still count: %v", opaque)
	}
}

func TestN8xDescribeEnvelopePolicyReachesChainVerification(t *testing.T) {
	pq := killFixPQ(t)
	g := killFixGrant(t, killGrantSuite(&SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq}, ""))
	chain := n8xChain(t, g)
	if env := DescribeEnvelope(chain, nil, nil, nil); env["ok"] != false {
		t.Fatalf("a PQ root with no pin or trusted root is refused: %v", env["reason"])
	}
	if env := DescribeEnvelope(chain, nil, nil, map[string]any{"pqPins": map[string]any{g.Principal.Public: pq.Public}}); env["ok"] != true {
		t.Fatalf("the pinned key verifies the root: %v", env["reason"])
	}
	if env := DescribeEnvelope(chain, nil, nil, map[string]any{"pqPins": map[string]any{g.Principal.Public: "AAAA"}}); env["ok"] != false {
		t.Fatal("a differing pin is refused")
	}
	if env := DescribeEnvelope(chain, nil, nil, map[string]any{"trustedRoot": chain[0]}); env["ok"] != true {
		t.Fatalf("a trusted root verifies itself: %v", env["reason"])
	}
}

func n8xEnv(kv ...any) map[string]any {
	m := map[string]any{"ok": true, "unsatisfiable": []any{}, "scopes": nil, "remainingBudgetHints": map[string]any{}}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func n8xScope(verb, res string) map[string]any {
	return map[string]any{"verbs": []any{verb}, "resources": []any{res}, "where": []any{}}
}

func TestN8xEnvelopePermitsRefusals(t *testing.T) {
	if !EnvelopePermits(n8xEnv(), "v", "r", nil, nil) {
		t.Fatal("an envelope with nothing narrowing permits")
	}
	for name, e := range map[string]map[string]any{
		"not ok":                n8xEnv("ok", false),
		"no unsatisfiable list": n8xEnv("unsatisfiable", nil),
		"unsatisfiable caveats": n8xEnv("unsatisfiable", []any{"x"}),
		"scopes not a list":     n8xEnv("scopes", "x"),
		"no scope matches":      n8xEnv("scopes", []any{n8xScope("other", "r")}),
	} {
		if EnvelopePermits(e, "v", "r", nil, nil) {
			t.Fatalf("%s must refuse", name)
		}
	}
	if !EnvelopePermits(n8xEnv("scopes", []any{n8xScope("v", "r")}), "v", "r", nil, nil) {
		t.Fatal("a matching scope permits")
	}
	// the scan stops at the first match, so a malformed scope after it is never read
	if !EnvelopePermits(n8xEnv("scopes", []any{n8xScope("v", "r"), "x"}), "v", "r", nil, nil) {
		t.Fatal("the first matching scope ends the scan")
	}
}

func TestN8xEnvelopePermitsDelegationDepthAndClock(t *testing.T) {
	depth := func(v any) map[string]any {
		return n8xEnv("remainingBudgetHints", map[string]any{"delegationDepthRemaining": v})
	}
	for v, want := range map[float64]bool{0: true, 1: true, 5: true, -1: false} {
		if got := EnvelopePermits(depth(v), "v", "r", nil, nil); got != want {
			t.Fatalf("remaining %v: %v", v, got)
		}
	}
	if EnvelopePermits(depth("x"), "v", "r", nil, nil) {
		t.Fatal("a non-number remaining depth refuses")
	}
	for _, c := range []float64{math.Inf(-1), math.Inf(1), math.NaN()} {
		c := c
		if EnvelopePermits(n8xEnv(), "v", "r", &c, nil) {
			t.Fatalf("a non-finite clock %v is refused", c)
		}
	}
	ok := 5.0
	if !EnvelopePermits(n8xEnv(), "v", "r", &ok, nil) {
		t.Fatal("a finite clock with no time hints permits")
	}
}

func TestN8xEnvelopePermitsToolCallRefusals(t *testing.T) {
	if ok, why := EnvelopePermitsToolCall(n8xEnv("ok", false, "reason", nil), map[string]any{"tool": "a"}); ok || why != "envelope not usable" {
		t.Fatalf("a null reason is no reason: %v %q", ok, why)
	}
	if ok, why := EnvelopePermitsToolCall(n8xEnv("ok", false, "reason", "boom"), map[string]any{"tool": "a"}); ok || why != "boom" {
		t.Fatalf("%v %q", ok, why)
	}
	env := n8xEnv("tools", []any{"a"})
	if ok, why := EnvelopePermitsToolCall(env, map[string]any{"tool": "b", "args": map[string]any{}}); ok || why != `tool "b" not authorized` {
		t.Fatalf("a tool outside the list: %v %q", ok, why)
	}
	if ok, why := EnvelopePermitsToolCall(env, map[string]any{"tool": "a", "args": map[string]any{}}); !ok || why != "" {
		t.Fatalf("a listed tool: %v %q", ok, why)
	}
}

func TestN8xLeaseWithTheSmallestTtl(t *testing.T) {
	lease := map[string]any{"cap_id": "c", "holder": "h", "issued_at": 1000.0, "renewed_at": 1000.0, "ttl_ms": 1.0, "renewals": 0.0, "last_seq": 0.0, "expires_at": 1001.0}
	if st := LeaseState(lease, 1000); !st.Live || st.ExpiresIn != 1 {
		t.Fatalf("a 1 ms lease is well formed: %+v", st)
	}
	lease["ttl_ms"], lease["expires_at"] = 0.0, 1000.0
	if st := LeaseState(lease, 1000); st.Live || st.Reason != "malformed lease" {
		t.Fatalf("a zero ttl is malformed: %+v", st)
	}
}

func TestN8xActionSpendUsdUnreadable(t *testing.T) {
	act := func(params any) map[string]any { return map[string]any{"action": map[string]any{"params": params}} }
	for name, a := range map[string]any{
		"not an object": "x", "no action": map[string]any{}, "no params": map[string]any{"action": map[string]any{}},
		"no amount": act(map[string]any{}), "negative": act(map[string]any{"amount": -1.0}), "not a number": act(map[string]any{"amount": "x"}),
		"other currency": act(map[string]any{"amount": 5.0, "currency": "eur"}),
	} {
		if usd, ok := ActionSpendUsd(a); ok || usd != 0 {
			t.Fatalf("%s: %v %v", name, usd, ok)
		}
	}
	if usd, ok := ActionSpendUsd(act(map[string]any{"amount": 5.0, "currency": "USD"})); !ok || usd != 5 {
		t.Fatalf("%v %v", usd, ok)
	}
}

func TestN8xRateWindowBoundary(t *testing.T) {
	rate := func(times ...any) bool {
		return AgentNativeCaveatEvaluator(map[string]any{"type": CaveatRate, "max": 1.0, "per_secs": 1.0},
			map[string]any{"now": 10000.0, "recentActionTimes": times})
	}
	if rate(9000.5) {
		t.Fatal("an action 999.5 ms ago is inside a 1 s window")
	}
	if !rate(9000.0) {
		t.Fatal("an action exactly 1 s ago is outside the window")
	}
	if rate(10000.0) {
		t.Fatal("an action at now counts")
	}
	if !rate(10000.5, 5000.0, "x") {
		t.Fatal("future, old and non-numeric times are not counted")
	}
}
