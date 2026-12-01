package pca

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

// p4xAz builds a PDP that reaches the policy decision for a validly signed PCActn, and records what the risk decision was given.
type p4xAz struct {
	g    *killGrant
	req  map[string]any
	pc   map[string]any
	dctx map[string]any
}

func p4xAzSetup(t *testing.T, gopts ...killGrantOpt) *p4xAz {
	t.Helper()
	g := killFixGrant(t, gopts...)
	signed := killFixPCActn(t, g, killAction{Verb: "refund", Resource: "orders/1", Params: map[string]any{"amount_cents": 500}})
	b, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	req := map[string]any{"subject": map[string]any{"type": "user", "id": "alice"}, "action": map[string]any{"name": "refund"},
		"resource": map[string]any{"type": "orders", "id": "1"}, "context": map[string]any{AuthzenActionKey: string(b)}}
	return &p4xAz{g: g, req: req}
}

func (s *p4xAz) pdp(mod func(*AuthzenConfig, *AuthzenContext, map[string]any)) *AuthzenPdp {
	aud := killFixAud
	cfg := AuthzenConfig{
		Now:                       func() int64 { return killFixNow },
		Audience:                  &aud,
		InsecureSkipPlanRootCheck: true,
		Authorizer:                func(map[string]any) (AuthzenAuthorizerResult, error) { return AuthzenAuthorizerResult{Allow: true}, nil },
		DeriveDecideInput: func(pc map[string]any, dctx map[string]any) (any, error) {
			s.pc, s.dctx = pc, dctx
			return map[string]any{}, nil
		},
		Decide: func(any) (*AuthzenDecision, error) {
			return &AuthzenDecision{ReleaseGuardianShare: true, Admit: true, R: 0.5}, nil
		},
	}
	ctx := &AuthzenContext{Grant: s.g.Grant, Policy: map[string]any{}}
	mapped := map[string]any{"verb": "refund", "resource": "orders/1", "params": map[string]any{"amount_cents": 500}}
	if mod != nil {
		mod(&cfg, ctx, mapped)
	}
	ctx.ToAction = func(map[string]any) map[string]any { return mapped }
	cfg.Resolve = func(map[string]any) (*AuthzenContext, error) { return ctx, nil }
	return NewAuthzenPdp(cfg)
}

func (s *p4xAz) permit(t *testing.T, pdp *AuthzenPdp) {
	t.Helper()
	s.pc, s.dctx = nil, nil
	if out := pdp.Evaluate(s.req); out["decision"] != true || s.dctx == nil {
		t.Fatalf("the signed request must reach the risk decision and permit: %v", out)
	}
}

func p4xAzDeny(out map[string]any) (stage string, adm map[string]any) {
	ctx, _ := out["context"].(map[string]any)
	adm, _ = ctx["reason_admin"].(map[string]any)
	stage, _ = adm["stage"].(string)
	return stage, adm
}

func TestP4xAzExactAudienceVerifies(t *testing.T) {
	s := p4xAzSetup(t)
	s.permit(t, s.pdp(nil))
}

func TestP4xAzAcceptAnyAudienceTakesTheProofsOwn(t *testing.T) {
	s := p4xAzSetup(t)
	s.permit(t, s.pdp(func(c *AuthzenConfig, _ *AuthzenContext, _ map[string]any) { c.Audience = nil; c.AcceptAnyAudience = true }))
	out := s.pdp(func(c *AuthzenConfig, _ *AuthzenContext, _ map[string]any) { c.Audience = nil }).Evaluate(s.req)
	if stage, _ := p4xAzDeny(out); out["decision"] != false || stage != "verify" {
		t.Fatalf("no audience and no opt-out refuses at verify: %v", out)
	}
}

func TestP4xAzBudgetIsGivenOrFresh(t *testing.T) {
	s := p4xAzSetup(t)
	s.permit(t, s.pdp(nil))
	if want := azFreshBudget(s.g.Grant, killFixNow); !reflect.DeepEqual(s.dctx["budget"], want) {
		t.Fatalf("fresh budget: %v want %v", s.dctx["budget"], want)
	}
	given := map[string]any{"marker": "given"}
	s.permit(t, s.pdp(func(_ *AuthzenConfig, c *AuthzenContext, _ map[string]any) { c.Budget = given }))
	if b, _ := s.dctx["budget"].(map[string]any); b["marker"] != "given" {
		t.Fatalf("a resolved budget is used as is: %v", s.dctx["budget"])
	}
}

func TestP4xAzChainIsResolvedOrTheProofs(t *testing.T) {
	s := p4xAzSetup(t)
	s.permit(t, s.pdp(nil))
	if s.pc["cap_chain"] == nil {
		t.Fatal("precondition: the PCActn carries a cap_chain")
	}
	if !reflect.DeepEqual(s.dctx["chain"], s.pc["cap_chain"]) {
		t.Fatalf("the proof's chain: %v", s.dctx["chain"])
	}
	s.permit(t, s.pdp(func(_ *AuthzenConfig, c *AuthzenContext, _ map[string]any) { c.Chain = "resolved" }))
	if s.dctx["chain"] != "resolved" {
		t.Fatalf("a resolved chain wins: %v", s.dctx["chain"])
	}
}

func TestP4xAzRiskDefaultsToEmptyObject(t *testing.T) {
	s := p4xAzSetup(t)
	s.permit(t, s.pdp(nil))
	if r, ok := s.dctx["risk"].(map[string]any); !ok || len(r) != 0 {
		t.Fatalf("default risk: %#v", s.dctx["risk"])
	}
	s.permit(t, s.pdp(func(_ *AuthzenConfig, c *AuthzenContext, _ map[string]any) { c.Risk = map[string]any{"marker": 1} }))
	if r, _ := s.dctx["risk"].(map[string]any); r["marker"] != 1 {
		t.Fatalf("resolved risk: %#v", s.dctx["risk"])
	}
}

func TestP4xAzOptionalDecisionContextMembers(t *testing.T) {
	s := p4xAzSetup(t)
	s.permit(t, s.pdp(nil))
	for _, k := range []string{"plan", "subject", "env"} {
		if v, has := s.dctx[k]; has {
			t.Errorf("%s is absent when none is given: %v", k, v)
		}
	}
	s.permit(t, s.pdp(func(_ *AuthzenConfig, c *AuthzenContext, m map[string]any) {
		c.Plan = map[string]any{"p": "plan"}
		m["subject"] = map[string]any{"s": "subj"}
		m["env"] = map[string]any{"e": "env"}
	}))
	if p, _ := s.dctx["plan"].(map[string]any); p["p"] != "plan" {
		t.Errorf("plan: %v", s.dctx["plan"])
	}
	if p, _ := s.dctx["subject"].(map[string]any); p["s"] != "subj" {
		t.Errorf("subject: %v", s.dctx["subject"])
	}
	if p, _ := s.dctx["env"].(map[string]any); p["e"] != "env" {
		t.Errorf("env: %v", s.dctx["env"])
	}
}

func TestP4xAzApprovalRequiredReasonsStayNilWhenAbsent(t *testing.T) {
	p := map[string]any{"action": map[string]any{"verb": "v", "resource": "r", "params_digest": "d"}}
	reasonsOf := func(d *AuthzenDecision) any {
		out := azApprovalRequired(p, d, nil, 7)
		return out["context"].(map[string]any)["reason_admin"].(map[string]any)["reasons"]
	}
	if got := reasonsOf(&AuthzenDecision{RequiredThreshold: map[string]any{"t": 2.0}}); got != nil {
		t.Errorf("no reasons: %#v", got)
	}
	got, _ := reasonsOf(&AuthzenDecision{RequiredThreshold: map[string]any{"t": 2.0}, Reasons: []any{"why"}}).([]any)
	if len(got) != 1 || got[0] != "why" {
		t.Errorf("reasons carried: %#v", got)
	}
}

func TestP4xAzApprovalRequiredCarriesTheGrantsGoalCommit(t *testing.T) {
	g := killFixGrant(t, killGrantEnvelope("goal_commit", "gc-p4x"))
	if env := ReadEnvelope(g.Grant); env == nil || env["goal_commit"] != "gc-p4x" {
		t.Fatalf("precondition: the envelope names the goal commit: %v", env)
	}
	p := map[string]any{"action": map[string]any{"verb": "v", "resource": "r", "params_digest": "d"}}
	d := &AuthzenDecision{RequiredThreshold: map[string]any{"t": 2.0}}
	if got := azApprovalRequired(p, d, g.Grant, 7)["context"].(map[string]any)[AuthzenApprovalKey].(map[string]any)["goal_commit"]; got != "gc-p4x" {
		t.Errorf("goal_commit: %v", got)
	}
	if got := azApprovalRequired(p, d, nil, 7)["context"].(map[string]any)[AuthzenApprovalKey].(map[string]any)["goal_commit"]; got != "" {
		t.Errorf("no envelope: %v", got)
	}
}

func TestP4xAzApprovalRequiredPanicsOnUnhashableAction(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("an action that cannot be hashed must panic, not yield an empty approval id")
		}
	}()
	p := map[string]any{"action": map[string]any{"verb": "v", "resource": "r", "params_digest": math.NaN()}}
	azApprovalRequired(p, &AuthzenDecision{RequiredThreshold: map[string]any{"t": 2.0}}, nil, 7)
}

func p4xAzStaticPdp(admits func(any, any) (bool, error)) *AuthzenPdp {
	no := false
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "read", "resource": "*"}}}
	return NewAuthzenPdp(AuthzenConfig{
		RequireProof:   &no,
		AdmitsConcrete: admits,
		Resolve:        func(map[string]any) (*AuthzenContext, error) { return &AuthzenContext{Policy: policy}, nil },
	})
}

func TestP4xAzStaticAdmissionUsesTheConfiguredAdmits(t *testing.T) {
	req := azKillReq()
	out := p4xAzStaticPdp(func(any, any) (bool, error) { return true, nil }).Evaluate(req)
	if out["decision"] != true || azKillAdminReason(t, out) != "statically admissible under the declared authority" {
		t.Fatalf("admitted: %v", out)
	}
	// the configured function decides even where the default would say otherwise
	write := azKillReq()
	write["action"] = map[string]any{"name": "write"}
	if out := p4xAzStaticPdp(func(any, any) (bool, error) { return true, nil }).Evaluate(write); out["decision"] != true {
		t.Fatalf("the configured admits wins: %v", out)
	}
	out = p4xAzStaticPdp(func(any, any) (bool, error) { return false, nil }).Evaluate(req)
	ctx := out["context"].(map[string]any)
	if out["decision"] != false || azKillAdminReason(t, out) != "action is not admissible under the declared authority" {
		t.Fatalf("refused: %v", out)
	}
	if _, has := ctx["error"]; has {
		t.Fatalf("a plain refusal carries no error status: %v", ctx)
	}
}

func TestP4xAzStaticAdmissionDefaultsToThePolicyVm(t *testing.T) {
	pdp := p4xAzStaticPdp(nil)
	if out := pdp.Evaluate(azKillReq()); out["decision"] != true {
		t.Fatalf("a read the policy admits: %v", out)
	}
	write := azKillReq()
	write["action"] = map[string]any{"name": "write"}
	if out := pdp.Evaluate(write); out["decision"] != false {
		t.Fatalf("a write it does not: %v", out)
	}
	bad := NewAuthzenPdp(AuthzenConfig{
		RequireProof: func() *bool { b := false; return &b }(),
		Resolve: func(map[string]any) (*AuthzenContext, error) {
			return &AuthzenContext{Policy: map[string]any{"vetoes": []any{nil}}}, nil
		},
	})
	out := bad.Evaluate(azKillReq())
	if r := azKillAdminReason(t, out); out["decision"] != false || !strings.HasPrefix(r, "evaluation error (fail closed): ") {
		t.Fatalf("a malformed policy fails closed as an error: %v", out)
	}
}

func TestP4xAzStaticAdmissionErrorFailsClosed(t *testing.T) {
	out := p4xAzStaticPdp(func(any, any) (bool, error) { return false, errors.New("nope") }).Evaluate(azKillReq())
	if r := azKillAdminReason(t, out); out["decision"] != false || r != "evaluation error (fail closed): nope" {
		t.Fatalf("got %v", out)
	}
}

func TestP4xAzEvaluationsOfNonBoxcarIsEmpty(t *testing.T) {
	pdp := azKillPermitPdp()
	for _, req := range []any{"not an object", map[string]any{}, map[string]any{"evaluations": "x"}} {
		res, err := pdp.Evaluations(req)
		if err != nil {
			t.Fatalf("%v: %v", req, err)
		}
		if got, ok := res["evaluations"].([]any); !ok || len(got) != 0 {
			t.Fatalf("%v: %#v", req, res)
		}
	}
}

func TestP4xAzSafeNonNegIntBoundaries(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{
		{json.Number("0"), true}, {float64(5), true}, {json.Number("9007199254740991"), true}, {float64(9007199254740991), true},
		{float64(9007199254740992), false}, {json.Number("-1"), false}, {json.Number("-0"), false}, {json.Number("1.5"), false},
		{json.Number("1e999"), false}, {math.NaN(), false}, {math.Inf(1), false}, {"7", false}, {nil, false}, {true, false},
	} {
		if got := azSafeNonNegInt(c.v); got != c.want {
			t.Errorf("%#v: got %v want %v", c.v, got, c.want)
		}
	}
}

func TestP4xAzMaxSearchLimitIsOneThousand(t *testing.T) {
	if AuthzenMaxSearchLimit != 1000 {
		t.Fatalf("limit %d", AuthzenMaxSearchLimit)
	}
}
