package pca

import (
	"strings"
	"testing"
)

func TestN1uSvHookIntJustBelowTheSafeMaximum(t *testing.T) {
	h := 9007199254740990.0
	if v, ok := svHookInt(&h); !ok || v != 9007199254740990 {
		t.Errorf("max-1: %v %v", v, ok)
	}
	n := -9007199254740990.0
	if v, ok := svHookInt(&n); !ok || v != -9007199254740990 {
		t.Errorf("-(max-1): %v %v", v, ok)
	}
}

func TestN1uSvChainLimitsAreReported(t *testing.T) {
	grant, p, o := l7zSVBase(t)
	long := []any{grant}
	for i := 0; i < MaxChainHops; i++ {
		long = append(long, map[string]any{})
	}
	p["cap_chain"] = long
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["cap_chain"] != "fail" || !strings.Contains(l7zReasons(v), "chain too long (max 16 hops)") {
		t.Errorf("long chain: %q %s", l7zChecks(t, v)["cap_chain"], l7zReasons(v))
	}
	p["cap_chain"] = []any{grant, map[string]any{"caveats": make([]any, MaxCaveatsPerHop+1)}}
	v = l7zSV(p, o)
	if c := l7zChecks(t, v); c["cap_chain"] != "fail" || !strings.Contains(l7zReasons(v), CaveatLimitReason) {
		t.Errorf("caveat limit: %q %s", l7zChecks(t, v)["cap_chain"], l7zReasons(v))
	}
}

func TestN1uSvIntentBindingPasses(t *testing.T) {
	ref, md := killFixDigest("ref"), killFixDigest("map")
	g := killFixGrant(t, killGrantGoal("pca-intent:v1:"+ref+":"+md))
	intent := map[string]any{"ref": ref, "map_digest": md, "goal_salt": g.GoalSalt, "fidelity_ppm": 900000.0, "residual_risk_ppm": 0.0}
	_, p, o := l13Base(t, g, killActExtra("intent", intent))
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["intent"] != "pass" {
		t.Errorf("intent %q (%s)", c["intent"], l7zReasons(v))
	}
}

func TestN1uSvTaintGate(t *testing.T) {
	prov := map[string]any{"trusted_refs": []any{killFixDigest("t")}}
	_, p, o := l13Base(t, killFixGrant(t), killActExtra("provenance", prov))
	pass := ServerVerify(p, ServerVerifyInput{Opts: o, Enforce: ServerEnforce{Taint: &TaintGate{Registry: MapTrustedInputRegistry{}, MaxTaint: 1}}})
	if c := l7zChecks(t, pass); c["taint_gate"] != "pass" {
		t.Errorf("a gate that accepts every taint: %q (%s)", c["taint_gate"], l7zReasons(pass))
	}
	fail := ServerVerify(p, ServerVerifyInput{Opts: o, Enforce: ServerEnforce{Taint: &TaintGate{}}})
	if c := l7zChecks(t, fail); c["taint_gate"] != "fail" || !strings.Contains(l7zReasons(fail), "taint: no trusted-input registry") {
		t.Errorf("a gate with no registry: %q (%s)", l7zChecks(t, fail)["taint_gate"], l7zReasons(fail))
	}
}

func TestN1uSvFreshnessGate(t *testing.T) {
	fr := map[string]any{"beacon_ref": killFixDigest("b"), "epoch": 1.0}
	_, p, o := l13Base(t, killFixGrant(t), killActExtra("freshness", fr))
	gate := ServerEnforce{Freshness: &FreshnessGate{MaxAgeMs: 1e15, EpochMs: 1000}}
	v := ServerVerify(p, ServerVerifyInput{Opts: o, Enforce: gate})
	if c := l7zChecks(t, v); c["freshness"] != "pass" {
		t.Errorf("a fresh anchor: %q (%s)", c["freshness"], l7zReasons(v))
	}
	// a clock that is not a safe integer is read as the far future, so the anchor is stale
	o["now"] = float64(killFixNow) + 0.5
	v = ServerVerify(p, ServerVerifyInput{Opts: o, Enforce: gate})
	if c := l7zChecks(t, v); c["freshness"] != "fail" {
		t.Errorf("a fractional clock: %q (%s)", c["freshness"], l7zReasons(v))
	}
}

func TestN1uSvPqPinNeedsAStringPinAndKey(t *testing.T) {
	grant, p, o := l7zSVBase(t)
	issuer, _ := grant["issuer"].(string)
	grant["alg"] = "ml-dsa-65"
	delete(grant, "pq_pk")
	o["pqPins"] = map[string]any{issuer: ""}
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["pq_pin"] != "fail" {
		t.Errorf("a grant without pq_pk against an empty pin: %q (%s)", c["pq_pin"], l7zReasons(v))
	}
}

func TestN1uSvDelegationDepthCounting(t *testing.T) {
	policyFor := func(max float64, hops int) string {
		g := killFixGrant(t, killGrantCaveats(map[string]any{"type": "delegation_depth", "max": max}))
		var opts []killActOpt
		if hops == 1 {
			child, err := Delegate(g.Grant, g.Agent, "", []any{l13RateCaveat()}, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			opts = append(opts, killActChain([]map[string]any{g.Grant, child}, g.Agent))
		}
		_, p, o := l13Base(t, g, opts...)
		if hops == 0 {
			p["cap_chain"] = []any{}
		}
		l13Ctx(o)["recentActionTimes"] = []any{}
		return l7zChecks(t, l7zSV(p, o))["policy"]
	}
	if got := policyFor(0, 0); got != "pass" {
		t.Errorf("empty chain, max 0: %q", got)
	}
	if got := policyFor(1, 1); got != "pass" {
		t.Errorf("one hop, max 1: %q", got)
	}
	if got := policyFor(0, 1); got != "fail" {
		t.Errorf("one hop, max 0: %q", got)
	}
}
