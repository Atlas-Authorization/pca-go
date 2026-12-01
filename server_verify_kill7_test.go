package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestP6xSvInsertionSort(t *testing.T) {
	cases := [][]string{{"b", "a"}, {"c", "b", "a"}, {"a", "b", "c"}, {"b", "c", "a"}, {"a"}, {}}
	for _, in := range cases {
		want := append([]string{}, in...)
		// a tiny reference sort, independent of the code under test
		for i := 0; i < len(want); i++ {
			for j := i + 1; j < len(want); j++ {
				if want[j] < want[i] {
					want[i], want[j] = want[j], want[i]
				}
			}
		}
		got := append([]string{}, in...)
		svInsertionSort(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("sort %v = %v, want %v", in, got, want)
		}
	}
}

// a chain of exactly the maximum number of hops is not "too long"
func TestP6xSvChainAtMaxHopsIsNotTooLong(t *testing.T) {
	grant, p, o := l7zSVBase(t)
	chain := []any{grant}
	for len(chain) < MaxChainHops {
		chain = append(chain, map[string]any{})
	}
	p["cap_chain"] = chain
	v := l7zSV(p, o)
	if strings.Contains(l7zReasons(v), "chain too long") {
		t.Fatalf("a chain of %d hops: %s", MaxChainHops, l7zReasons(v))
	}
}

func TestP6xSvChainRootMustBeTheGrant(t *testing.T) {
	grant, p, o := l7zSVBase(t)
	other := map[string]any{}
	for k, x := range grant {
		other[k] = x
	}
	other["id"] = "another-grant-id"
	p["cap_chain"] = []any{other}
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["cap_chain"] != "fail" || !strings.Contains(l7zReasons(v), "cap_chain: chain root is not the grant") {
		t.Fatalf("cap_chain %q (%s)", l7zChecks(t, v)["cap_chain"], l7zReasons(v))
	}
}

// a single-hop chain still has its leaf signature checked
func TestP6xSvSingleHopLeafSignatureChecked(t *testing.T) {
	_, p, o := l7zSVBase(t)
	if n := len(p["cap_chain"].([]any)); n != 1 {
		t.Fatalf("fixture chain has %d hops", n)
	}
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["leaf_signature"] != "pass" {
		t.Fatalf("leaf_signature %q (%s)", c["leaf_signature"], l7zReasons(v))
	}
}

// a hybrid leaf is bound to the holder_pq commitment its capability carries
func TestP6xSvHybridLeafCommitment(t *testing.T) {
	pq := killFixPQ(t)
	g := killFixGrant(t, killGrantSuite(nil, holderPqCommitment(pq.Public)))
	grant, p, o := l13Base(t, g, killActSuite(&SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq}))
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["leaf_signature"] != "pass" {
		t.Fatalf("committed hybrid leaf: %q (%s)", c["leaf_signature"], l7zReasons(v))
	}
	delete(grant, "holder_pq")
	delete(p["cap_chain"].([]any)[0].(map[string]any), "holder_pq")
	v = l7zSV(p, o)
	if c := l7zChecks(t, v); c["leaf_signature"] != "fail" || !strings.Contains(l7zReasons(v), "holder carries no holder_pq commitment") {
		t.Fatalf("uncommitted hybrid leaf: %q (%s)", c["leaf_signature"], l7zReasons(v))
	}
}

// neither infinity is a finite clock
func TestP6xSvInfiniteClockRefused(t *testing.T) {
	for _, inf := range []float64{math.Inf(1), math.Inf(-1)} {
		_, p, o := l7zSVBase(t)
		o["now"] = inf
		v := l7zSV(p, o)
		if v["allow"] != false || !strings.Contains(l7zReasons(v), "the verifier clock is not a finite time") {
			t.Errorf("now %v: %v", inf, v)
		}
	}
}

// an explicit null env in the v2 context is dropped when the verify context has none
func TestP6xSvV2NullEnvDropped(t *testing.T) {
	f := newV2Fx(t)
	p, o := n6sV2Input(t, f)
	o["intentV2"].(map[string]any)["env"] = nil
	if r := l7zReasons(l7zSV(p, o)); strings.Contains(r, "env must be an object") {
		t.Fatalf("null env kept: %s", r)
	}
}

// params the canonical form cannot hash raise the verifier error, not a digest mismatch
func TestP6xSvUnhashableOperationParams(t *testing.T) {
	_, p, o := l7zSVBase(t)
	o["operation"] = map[string]any{"verb": "refund", "resource": "orders/1", "params": make(chan int)}
	v := l7zSV(p, o)
	if v["allow"] != false || strings.Contains(l7zReasons(v), "does not match the params of this") {
		t.Fatalf("verdict: %v", v)
	}
}

// p6xEpochInput is a PCActn, its options and a guardian-signed revocation epoch for the grant (maxAgeMs is added when given).
func p6xEpochInput(t *testing.T, maxAge any, opts ...killActOpt) (map[string]any, map[string]any) {
	t.Helper()
	seed := make([]byte, 32)
	seed[0] = 9
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	grant, p, o := l13Base(t, killFixGrant(t), opts...)
	ep, err := SignRevocationEpoch(seed, RevocationEpochBody{InstanceID: "inst-1", GrantRef: grant["id"].(string), Epoch: 1, SetSize: 0,
		Root: killFixDigest("root"), IssuedAt: killFixNow - 1_000, NotAfter: killFixNow + 60_000})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{"guardianPublic": kp.Public, "epoch": l7zNorm(t, ep)}
	if maxAge != nil {
		m["maxAgeMs"] = maxAge
	}
	l13Ctx(o)["revocationEpoch"] = m
	return p, o
}

// a maxAgeMs that is not a number sets no age limit
func TestP6xSvEpochNonNumericMaxAge(t *testing.T) {
	for _, maxAge := range []any{nil, "soon"} {
		p, o := p6xEpochInput(t, maxAge)
		v := l7zSV(p, o)
		if got := l7zChecks(t, v)["freshness"]; got != "pass" {
			t.Errorf("maxAgeMs %v: freshness %q (%s)", maxAge, got, l7zReasons(v))
		}
	}
}

// a passing revocation epoch never lifts a freshness failure the enforced gate reported
func TestP6xSvEpochDoesNotOverwriteStaleAnchor(t *testing.T) {
	fr := map[string]any{"beacon_ref": killFixDigest("b"), "epoch": 1.0}
	p, o := p6xEpochInput(t, nil, killActExtra("freshness", fr))
	v := ServerVerify(p, ServerVerifyInput{Opts: o, Enforce: ServerEnforce{Freshness: &FreshnessGate{MaxAgeMs: 1, EpochMs: 1000}}})
	if got := l7zChecks(t, v)["freshness"]; got != "fail" {
		t.Errorf("freshness %q (%s)", got, l7zReasons(v))
	}
}

// the reversibility class the predicates see: the stricter of the declared and the authoritative class; on equal rank the authoritative one
func TestP6xSvReversibilityClassSeenByPredicates(t *testing.T) {
	for _, tc := range []struct{ declared, auth, want string }{
		{"irreversible", "reversible", "irreversible"},
		{"irreversible", "zzz-auth", "zzz-auth"},
	} {
		pred := map[string]any{"verb": "refund", "resource": "orders/*",
			"where": []any{map[string]any{"field": "action.reversibility_class", "op": "eq", "value": tc.want}}}
		_, p, o := l13Base(t, killFixGrant(t, killGrantPredicates(pred)))
		p["action"].(map[string]any)["reversibility_class"] = tc.declared
		l13Ctx(o)["reversibilityClass"] = tc.auth
		v := l7zSV(p, o)
		if got := l7zChecks(t, v)["policy"]; got != "pass" {
			t.Errorf("declared %s, authoritative %s: policy %q (%s)", tc.declared, tc.auth, got, l7zReasons(v))
		}
	}
}

// the subject reaches the predicates
func TestP6xSvSubjectReachesPredicates(t *testing.T) {
	pred := map[string]any{"verb": "refund", "resource": "orders/*",
		"where": []any{map[string]any{"field": "subject", "op": "eq", "value": "alice"}}}
	_, p, o := l13Base(t, killFixGrant(t, killGrantPredicates(pred)))
	l13Ctx(o)["subject"] = "alice"
	v := l7zSV(p, o)
	if got := l7zChecks(t, v)["policy"]; got != "pass" {
		t.Errorf("policy %q (%s)", got, l7zReasons(v))
	}
}

// a delegated max_blast_radius caveat sees the verifier's blast radius
func TestP6xSvDelegatedBlastRadius(t *testing.T) {
	g := killFixGrant(t)
	child, err := Delegate(g.Grant, g.Agent, "", []any{map[string]any{"type": "max_blast_radius", "max": 0.5}}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, p, o := l13Base(t, g, killActChain([]map[string]any{g.Grant, child}, g.Agent))
	l13Ctx(o)["risk"] = map[string]any{"semanticDistance": 0.0, "reversibility": 0.0, "blastRadius": 0.3, "taint": 0.0, "confidence": 1.0, "age": 0.0}
	v := l7zSV(p, o)
	if got := l7zChecks(t, v)["delegated_caveats"]; got != "pass" {
		t.Errorf("delegated_caveats %q (%s)", got, l7zReasons(v))
	}
}

// a leaf with fewer caveats than the grant adds no delegated caveats (and does not fault)
func TestP6xSvLeafWithFewerCaveatsThanGrant(t *testing.T) {
	g := killFixGrant(t, killGrantCaveats(l13RateCaveat()))
	grant, p, o := l13Base(t, g)
	p["cap_chain"] = []any{grant, map[string]any{"caveats": []any{}}}
	v := l7zSV(p, o)
	if strings.Contains(l7zReasons(v), "out of range") {
		t.Fatalf("reasons: %s", l7zReasons(v))
	}
}

// the signed plan node's class reaches the envelope caveats
func TestP6xSvPlanNodeClassReachesEnvelopeCaveats(t *testing.T) {
	for _, tc := range []struct{ class, want string }{{"reversible", "pass"}, {"irreversible", "fail"}} {
		g := killFixGrant(t, killGrantCaveats(map[string]any{"type": "reversibility_max", "class": "reversible"}))
		_, p, o := l13Base(t, g)
		delete(p["action"].(map[string]any), "reversibility_class")
		l13Ctx(o)["plan"].([]any)[0].(map[string]any)["reversibility_class"] = tc.class
		v := l7zSV(p, o)
		if got := l7zChecks(t, v)["policy"]; got != tc.want {
			t.Errorf("node class %s: policy %q (%s)", tc.class, got, l7zReasons(v))
		}
	}
}

// the budget rides along only on an escalation that supplied one
func TestP6xSvBudgetOnlyOnEscalationWithBudget(t *testing.T) {
	_, p, o := l7zSVBase(t)
	if _, has := l7zSV(p, o)["budget"]; has {
		t.Error("a verdict with no budget supplied reports a budget")
	}
	l13Ctx(o)["budget"] = map[string]any{"B": jsNumber(100), "tau": jsNumber(float64(killFixNow)), "asOf": jsNumber(float64(killFixNow))}
	o["audience"] = "another-audience"
	v := l7zSV(p, o)
	if v["allow"] != false {
		t.Fatalf("allowed: %v", v)
	}
	if _, has := v["budget"]; has {
		t.Errorf("a denial reports a budget: %v", l7zReasons(v))
	}
}

// a requirement the verifier does not understand fails closed
func TestP6xSvUnknownAssuranceRequirementFails(t *testing.T) {
	_, p, o := l7zSVBase(t)
	o["requireAssurance"] = map[string]any{"bogus": true}
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["assurance"] != "fail" || !strings.Contains(l7zReasons(v), "unknown assurance requirement(s)") {
		t.Fatalf("assurance %q (%s)", l7zChecks(t, v)["assurance"], l7zReasons(v))
	}
}

// a max_uses caveat bound by the caveat language is reported
func TestP6xSvK1BoundReported(t *testing.T) {
	g := killFixGrantWithRootCaveats(t, killFixGrant(t), map[string]any{"type": "max_uses", "id": "u1", "n": 3.0, "until": float64(killFixNow + 3_600_000)})
	_, p, o := l13Base(t, g)
	v := ServerVerify(p, ServerVerifyInput{Opts: o, K1: &K1Input{}})
	if b, ok := v["k1Bound"].([]any); !ok || len(b) == 0 {
		t.Fatalf("k1Bound %#v (%s)", v["k1Bound"], l7zReasons(v))
	}
}

// a guardianPublic that is not a string pins no guardian: an epoch naming the empty guardian is not accepted as signed by it
func TestP6xSvEpochNonStringGuardianPin(t *testing.T) {
	p, o := p6xEpochInput(t, nil)
	re := l13Ctx(o)["revocationEpoch"].(map[string]any)
	re["guardianPublic"] = 5.0
	re["epoch"].(map[string]any)["guardian"] = ""
	v := l7zSV(p, o)
	if got := l7zChecks(t, v)["freshness"]; got != "fail" || !strings.Contains(l7zReasons(v), "freshness: revocation epoch not signed by the pinned guardian") {
		t.Fatalf("freshness %q (%s)", got, l7zReasons(v))
	}
}

// the plan leaf is recomputed over the conditions digest the PCActn carries
func TestP6xSvPlanInclusionUsesCarriedConditionsDigest(t *testing.T) {
	_, p, o := l7zSVBase(t)
	if c := l7zChecks(t, l7zSV(p, o)); c["plan_inclusion"] != "pass" {
		t.Fatalf("base plan_inclusion %q", c["plan_inclusion"])
	}
	p["plan"].(map[string]any)["conditions_digest"] = killFixDigest("other-conditions")
	if c := l7zChecks(t, l7zSV(p, o)); c["plan_inclusion"] != "fail" {
		t.Errorf("a conditions digest the plan was not built over: %q", c["plan_inclusion"])
	}
}
