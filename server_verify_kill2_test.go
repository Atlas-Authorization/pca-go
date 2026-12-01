package pca

import (
	"strings"
	"testing"
)

// l13Base is l7zSVBase for any grant: the normalized grant, a signed PCActn over it and the options that fit them.
func l13Base(t *testing.T, g *killGrant, opts ...killActOpt) (map[string]any, map[string]any, map[string]any) {
	t.Helper()
	p := l7zNorm(t, killFixPCActn(t, g, killAction{}, opts...))
	grant := l7zNorm(t, g.Grant)
	dg, err := ParamsDigest(map[string]any{"amount_cents": 500})
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	nodes := []any{map[string]any{"id": "n1", "verb": "refund", "resource": "orders/1", "params_digest": dg}}
	o := map[string]any{"grant": grant, "now": killFixNow, "audience": killFixAud,
		"context": map[string]any{"plan": nodes, "planAuthorized": true}}
	return grant, p, o
}

func l13Ctx(o map[string]any) map[string]any { return o["context"].(map[string]any) }

func TestL13SvFreshAtPolicyRequired(t *testing.T) {
	_, p, o := l13Base(t, killFixGrant(t))
	o["freshAt"] = map[string]any{"require": true}
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["fresh_at"] != "fail" || !strings.Contains(l7zReasons(v), "a consistency token is required") {
		t.Errorf("fresh_at: %v %s", l7zChecks(t, v), l7zReasons(v))
	}
}

func TestL13SvIntentV2ContextWithoutModelRules(t *testing.T) {
	_, p, o := l13Base(t, killFixGrant(t))
	o["intentV2"] = map[string]any{"policy": "x"}
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["schema"] != "fail" || !strings.Contains(l7zReasons(v), "malformed v2 context: policy must be an object") {
		t.Errorf("schema: %v %s", l7zChecks(t, v), l7zReasons(v))
	}
}

// a chain with no hops has delegation depth 0, not -1
func TestL13SvEmptyChainDepthIsZero(t *testing.T) {
	for _, tc := range []struct {
		max  float64
		want string
	}{{5, "pass"}, {-1, "fail"}} {
		g := killFixGrant(t, killGrantCaveats(map[string]any{"type": "delegation_depth", "max": tc.max}))
		_, p, o := l13Base(t, g)
		p["cap_chain"] = []any{}
		if c := l7zChecks(t, l7zSV(p, o)); c["policy"] != tc.want {
			t.Errorf("max %v: policy %q, want %q", tc.max, c["policy"], tc.want)
		}
	}
}

// the context params reach the predicates
func TestL13SvContextParamsReachPredicates(t *testing.T) {
	for _, tc := range []struct {
		limit float64
		want  string
	}{{1000, "pass"}, {100, "fail"}} {
		pred := map[string]any{"verb": "refund", "resource": "orders/*",
			"where": []any{map[string]any{"field": "action.params.amount_cents", "op": "lte", "value": tc.limit}}}
		_, p, o := l13Base(t, killFixGrant(t, killGrantPredicates(pred)))
		l13Ctx(o)["params"] = map[string]any{"amount_cents": 500}
		if c := l7zChecks(t, l7zSV(p, o)); c["policy"] != tc.want {
			t.Errorf("limit %v: policy %q, want %q", tc.limit, c["policy"], tc.want)
		}
	}
}

// the signed tool_binding reaches the tool_schema caveats
func TestL13SvToolBindingReachesToolSchema(t *testing.T) {
	cv, err := ToolSchemaCaveat("refund", map[string]any{"props": map[string]any{"x": map[string]any{"type": "string"}}})
	if err != nil {
		t.Fatal(err)
	}
	g := killFixGrant(t, killGrantCaveats(cv))
	for _, tc := range []struct{ binding, want string }{{cv["signature_digest"].(string), "pass"}, {killFixDigest("other-tool"), "fail"}} {
		_, p, o := l13Base(t, g, killActExtra("tool_binding", tc.binding))
		if c := l7zChecks(t, l7zSV(p, o)); c["policy"] != tc.want {
			t.Errorf("binding %q: policy %q, want %q", tc.binding, c["policy"], tc.want)
		}
	}
}

// the server-side PQ pins reach the chain re-verification of the policy decision
func TestL13SvPqPinsReachPolicyDecision(t *testing.T) {
	pq := killFixPQ(t)
	g := killFixGrant(t, killGrantSuite(&SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq}, ""))
	_, p, o := l13Base(t, g)
	o["pqPins"] = map[string]any{g.Principal.Public: pq.Public}
	if c := l7zChecks(t, l7zSV(p, o)); c["policy"] != "pass" {
		t.Errorf("pinned hybrid grant: policy %q", c["policy"])
	}
}

func l13RateCaveat() map[string]any {
	return map[string]any{"type": "rate", "max": 5.0, "per_secs": 60.0}
}

// recentActionTimes reaches the envelope caveats
func TestL13SvRecentActionTimesReachEnvelopeCaveats(t *testing.T) {
	_, p, o := l13Base(t, killFixGrant(t, killGrantCaveats(l13RateCaveat())))
	l13Ctx(o)["recentActionTimes"] = []any{}
	if c := l7zChecks(t, l7zSV(p, o)); c["policy"] != "pass" {
		t.Errorf("policy %q", c["policy"])
	}
}

// ... and the caveats a delegation hop added
func TestL13SvRecentActionTimesReachDelegatedCaveats(t *testing.T) {
	g := killFixGrant(t)
	child, err := Delegate(g.Grant, g.Agent, "", []any{l13RateCaveat()}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, p, o := l13Base(t, g, killActChain([]map[string]any{g.Grant, child}, g.Agent))
	l13Ctx(o)["recentActionTimes"] = []any{}
	if c := l7zChecks(t, l7zSV(p, o)); c["delegated_caveats"] != "pass" {
		t.Errorf("delegated_caveats %q", c["delegated_caveats"])
	}
}

// a caution the PCActn signs is a floor under the risk
func TestL13SvCautionFloorsRisk(t *testing.T) {
	risk := map[string]any{"semanticDistance": 0.0, "reversibility": 0.0, "blastRadius": 0.0, "taint": 0.0, "confidence": 1.0, "age": 0.0}
	rOf := func(opts ...killActOpt) float64 {
		_, p, o := l13Base(t, killFixGrant(t), opts...)
		l13Ctx(o)["risk"] = risk
		f, _ := jsNum(l7zSV(p, o)["r"])
		return f
	}
	if r := rOf(); r >= 1 {
		t.Fatalf("baseline risk %v", r)
	}
	if r := rOf(killActExtra("caution", 1.0)); r != 1 {
		t.Errorf("risk with caution 1: %v", r)
	}
}

// a K1 caveat on the capability: only a configured caveat-language input lets it pass
func TestL13SvK1CaveatNeedsConfiguredInput(t *testing.T) {
	g := killFixGrantWithRootCaveats(t, killFixGrant(t), map[string]any{"type": "sealed"})
	_, p, o := l13Base(t, g)
	v := ServerVerify(p, ServerVerifyInput{Opts: o, K1: &K1Input{}})
	if c := l7zChecks(t, v); c["policy"] != "pass" || c["delegated_caveats"] != "pass" {
		t.Errorf("configured: policy %q delegated_caveats %q (%s)", c["policy"], c["delegated_caveats"], l7zReasons(v))
	}
	v = l7zSV(p, o)
	if c := l7zChecks(t, v); c["delegated_caveats"] != "fail" || !strings.Contains(l7zReasons(v), "the caveat language is not configured") {
		t.Errorf("unconfigured: %q (%s)", c["delegated_caveats"], l7zReasons(v))
	}
}

// the plain caveats of a verified narrow block are evaluated as delegated caveats
func TestL13SvNarrowPlainCaveatsEvaluated(t *testing.T) {
	g := killFixGrant(t)
	grant, p, o := l13Base(t, g)
	n := map[string]any{"v": jsNumber(1), "kind": "pca-narrow", "cap_hash": g12Hash(t, grant), "holder": g.Agent.Public,
		"caveats": []any{map[string]any{"type": "predicates", "allow": []any{}}},
		"iat":     jsNumber(float64(killFixNow - 1_000)), "not_after": jsNumber(float64(killFixNow + 60_000)), "nonce": b64.EncodeToString(make([]byte, 16))}
	body, err := canonBytes(n)
	if err != nil {
		t.Fatal(err)
	}
	n["sig"] = b64.EncodeToString(g.Agent.Sign(append([]byte(NarrowDomain), body...)))
	v := ServerVerify(p, ServerVerifyInput{Opts: o, K1: &K1Input{Narrow: n, HasNarrow: true}})
	if c := l7zChecks(t, v); c["delegated_caveats"] != "fail" || !strings.Contains(l7zReasons(v), "predicates") {
		t.Errorf("narrow: %q (%s)", l7zChecks(t, v)["delegated_caveats"], l7zReasons(v))
	}
}

// an escalation keeps the post-decision budget
func TestL13SvEscalationKeepsBudget(t *testing.T) {
	_, p, o := l13Base(t, killFixGrant(t))
	o["freshAt"] = map[string]any{"require": true}
	o["require"] = []any{}
	l13Ctx(o)["budget"] = map[string]any{"B": jsNumber(100), "tau": jsNumber(float64(killFixNow)), "asOf": jsNumber(float64(killFixNow))}
	v := l7zSV(p, o)
	if v["allow"] != false {
		t.Fatalf("allowed: %v", v)
	}
	if _, has := v["budget"]; !has {
		t.Errorf("an escalation lost its budget: %v", l7zReasons(v))
	}
}

func TestL13SvBeaconPqPinsReachVerifier(t *testing.T) {
	g := killFixGrant(t)
	pq := killFixPQ(t)
	b := killFixBeacon(t, g, 1, &SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq})
	pk, _ := b.Beacon["pq_pk"].(string)
	b.Ctx["pqPins"] = map[string]any{b.Issuer.Public: pk}
	_, p, o := l13Base(t, g, b.Freshness())
	l13Ctx(o)["beacon"] = b.Ctx
	if c := l7zChecks(t, l7zSV(p, o)); c["beacon"] != "pass" {
		t.Errorf("pinned hybrid beacon: %q", c["beacon"])
	}
}
