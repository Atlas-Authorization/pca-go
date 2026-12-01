package pca

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

// l14Exec is an allowed g01.pay execution: the presented PCActn, its grant, the operation and complete options.
func l14Exec(t *testing.T, extra map[string]any) (map[string]any, map[string]any, ExecutionOperation, AuthorizeExecutionOptions) {
	t.Helper()
	k := g01Keyset(t)
	g := g01Grant(t, k.principal, k.agent, nil)
	p := g01Act(t, g, []map[string]any{g}, k.agent, "", g01Now, 1, extra)
	op := ExecutionOperation{Verb: "g01.pay", Resource: "acct/1", Params: g01Params()}
	opts := AuthorizeExecutionOptions{Audience: g01Aud, Grant: g, State: NewMemoryStateStore(),
		IsRevoked: func(_, _ map[string]any) (bool, error) { return false, nil },
		Now:       func() int64 { return g01Now },
		Risk: func(gr, _, pc map[string]any) map[string]any {
			r, _ := InsecureCalmRisk(nil, gr, pc)
			return r
		},
		Provenance: harnessProv()}
	return p, g, op, opts
}

func TestL14AuthorizeExecutionAllows(t *testing.T) {
	p, g, op, opts := l14Exec(t, nil)
	d := AuthorizeExecution(p, op, opts)
	if !d.Allow || d.PCActn == nil || d.Grant == nil || d.Verdict == nil || d.Assurance == nil || !reflect.DeepEqual(d.Grant, g) {
		t.Fatalf("%+v", d)
	}
	// no resource named: the signed one is the operation's
	p, _, op, opts = l14Exec(t, nil)
	op.Resource = ""
	if d := AuthorizeExecution(p, op, opts); !d.Allow {
		t.Fatalf("resource omitted: %+v", d)
	}
}

func TestL14AuthorizeExecutionClockAndConfig(t *testing.T) {
	p, _, op, opts := l14Exec(t, nil)
	opts.Now = func() int64 { return g01Now + 315_360_000_000 } // ten years on: the proof has expired
	if d := AuthorizeExecution(p, op, opts); d.Allow || d.Kind != ExecutionDenyAuthn || d.Status != 401 || d.Checks["validity"] != "fail" {
		t.Fatalf("expired: %+v", d)
	}
	// no clock option: the wall clock, never a nil call
	p, _, op, opts = l14Exec(t, nil)
	opts.Now = nil
	if d := AuthorizeExecution(p, op, opts); d.Verdict == nil || strings.HasPrefix(d.Reason, "authorization error") {
		t.Fatalf("wall clock: %+v", d)
	}
	// a wrong audience is an authn failure
	p, _, op, opts = l14Exec(t, nil)
	opts.Audience = "elsewhere"
	if d := AuthorizeExecution(p, op, opts); d.Allow || d.Kind != ExecutionDenyAuthn || d.Status != 401 {
		t.Fatalf("audience: %+v", d)
	}
	// a negative retry count is a configuration error
	p, _, op, opts = l14Exec(t, nil)
	n := -1
	opts.ClaimRetries = &n
	if d := AuthorizeExecution(p, op, opts); d.Kind != ExecutionDenyConfig || d.Status != 403 || d.Reason != "claimRetries must be a non-negative integer (fail closed)" {
		t.Fatalf("retries: %+v", d)
	}
	// the binding denial is a 403
	p, _, op, opts = l14Exec(t, nil)
	op.Verb = "g01.other"
	if d := AuthorizeExecution(p, op, opts); d.Kind != ExecutionDenyBinding || d.Status != 403 {
		t.Fatalf("binding: %+v", d)
	}
	// no risk option: the amount risk, never a nil call
	p, _, op, opts = l14Exec(t, nil)
	opts.Risk = nil
	if d := AuthorizeExecution(p, op, opts); d.Verdict == nil || strings.HasPrefix(d.Reason, "authorization error") {
		t.Fatalf("default risk: %+v", d)
	}
}

func TestL14AuthorizeExecutionResolvesTheGrant(t *testing.T) {
	p, g, op, opts := l14Exec(t, nil)
	opts.Grant = nil
	gotRef := "unset"
	opts.ResolveGrant = func(ref string, _ map[string]any) (map[string]any, error) { gotRef = ref; return g, nil }
	if d := AuthorizeExecution(p, op, opts); !d.Allow || gotRef != p["grant_ref"].(string) {
		t.Fatalf("resolved: %+v ref=%q", d, gotRef)
	}
	opts.ResolveGrant = func(string, map[string]any) (map[string]any, error) { return nil, nil }
	if d := AuthorizeExecution(p, op, opts); d.Allow || d.Kind != ExecutionDenyAuthn || d.Status != 401 || d.Reason != "unknown grant_ref" {
		t.Fatalf("unknown: %+v", d)
	}
	opts.ResolveGrant = func(string, map[string]any) (map[string]any, error) { return nil, l14Err("boom") }
	if d := AuthorizeExecution(p, op, opts); d.Allow || d.Kind != ExecutionDenyPolicy || d.Status != 403 || d.Reason != "authorization error (fail closed): boom" {
		t.Fatalf("error: %+v", d)
	}
	opts.ResolveGrant = func(string, map[string]any) (map[string]any, error) { panic("kaboom") }
	if d := AuthorizeExecution(p, op, opts); d.Allow || d.Kind != ExecutionDenyPolicy || d.Status != 403 || d.Reason != "authorization error (fail closed): kaboom" {
		t.Fatalf("panic: %+v", d)
	}
}

type l14Err string

func (e l14Err) Error() string { return string(e) }

func TestL14AuthorizeExecutionPlanApproval(t *testing.T) {
	p, _, op, opts := l14Exec(t, nil)
	var gotRef, gotRoot string
	opts.IsPlanAuthorized = func(ref, root string) bool { gotRef, gotRoot = ref, root; return true }
	if d := AuthorizeExecution(p, op, opts); !d.Allow {
		t.Fatalf("approved: %+v", d)
	}
	pl, _ := p["plan"].(map[string]any)
	if root, _ := pl["root"].(string); gotRoot != root || gotRoot == "" || gotRef != p["grant_ref"].(string) {
		t.Fatalf("hook args: ref=%q root=%q", gotRef, gotRoot)
	}
	p, _, op, opts = l14Exec(t, nil)
	opts.IsPlanAuthorized = func(string, string) bool { return false }
	if d := AuthorizeExecution(p, op, opts); d.Allow || d.Verdict == nil || d.Checks["plan_root_authorized"] != "fail" {
		t.Fatalf("not approved: %+v", d)
	}
}

func TestL14AuthorizeExecutionBudgetConflictRetries(t *testing.T) {
	why := "replay: concurrent state update for this holder kept conflicting (fail closed, retry the request)"
	for _, c := range []struct {
		retries *int
		calls   int
	}{{nil, 4}, {l14Int(0), 1}, {l14Int(2), 3}} {
		p, _, op, opts := l14Exec(t, map[string]any{"caution": json.Number("0.3")})
		calls := 0
		opts.State = goBBudgetHook{MemoryStateStore: NewMemoryStateStore(), claim: func(string, int64, map[string]any, map[string]any) (BudgetClaim, ClaimResult, error) {
			calls++
			return BudgetConflict, ClaimResult{}, nil
		}}
		opts.ClaimRetries = c.retries
		d := AuthorizeExecution(p, op, opts)
		if calls != c.calls {
			t.Fatalf("retries %v: %d claims, want %d (%+v)", c.retries, calls, c.calls, d)
		}
		if d.Allow || d.Kind != ExecutionDenyReplay || d.Status != 403 || d.Reason != why || !reflect.DeepEqual(d.Checks, map[string]string{"replay": "fail"}) {
			t.Fatalf("denial: %+v", d)
		}
		if d.Verdict == nil || d.Verdict.Reason != why || !reflect.DeepEqual(d.Verdict.Reasons, []string{why}) {
			t.Fatalf("verdict: %+v", d.Verdict)
		}
	}
}

func l14Int(n int) *int { return &n }

func TestL14AmountRisk(t *testing.T) {
	k := g01Keyset(t)
	g := deepCopy(g01Grant(t, k.principal, k.agent, nil)).(map[string]any)
	for _, c := range g["caveats"].([]any) {
		if m, _ := c.(map[string]any); m["type"] == envelopeCaveat {
			m["risk_policy"].(map[string]any)["kappa"] = json.Number("100")
		}
	}
	if ReadEnvelope(g) == nil {
		t.Fatal("the edited grant has no readable envelope")
	}
	br := func(params map[string]any, field string) any {
		r := AmountRisk(g, params, field)
		if r == nil {
			return nil
		}
		return r["blastRadius"]
	}
	if got := br(map[string]any{"amount": 25.0}, ""); got != 0.25 {
		t.Fatalf("default field: %v", got)
	}
	if got := br(map[string]any{"total": 25.0}, "total"); got != 0.25 {
		t.Fatalf("named field: %v", got)
	}
	if got := br(map[string]any{"amount": 400.0}, ""); got != 1.0 {
		t.Fatalf("over kappa clamps to 1: %v", got)
	}
	if got := br(map[string]any{"amount": 150.0}, ""); got != 1.0 {
		t.Fatalf("1.5 clamps to 1: %v", got)
	}
	if got := br(map[string]any{"amount": -5.0}, ""); got != 0.0 {
		t.Fatalf("negative clamps to 0: %v", got)
	}
	for name, v := range map[string]any{"string": "x", "missing": nil, "inf": math.Inf(1), "neginf": math.Inf(-1), "nan": math.NaN()} {
		params := map[string]any{}
		if v != nil {
			params["amount"] = v
		}
		if got := br(params, ""); got != nil {
			t.Fatalf("%s must give no inputs: %v", name, got)
		}
	}
}

func TestL14ExecutionDecisiveReason(t *testing.T) {
	noise := "x: risk input(s) missing"
	cases := []struct {
		name    string
		checks  map[string]string
		reasons []string
		want    string
	}{
		{"core order, not report order", map[string]string{"chain": "fail", "wire": "fail"}, []string{"chain: c", "wire: w"}, "wire: w"},
		{"core order wire before version", map[string]string{"version": "fail", "wire": "fail"}, []string{"version: v", "wire: w"}, "wire: w"},
		{"core before non-core", map[string]string{"zzz": "fail", "wire": "fail"}, []string{"zzz: z", "wire: w"}, "wire: w"},
		{"non-core follow report order", map[string]string{"zeta": "fail", "alpha": "fail"}, []string{"zeta: z", "alpha: a"}, "zeta: z"},
		{"tie on report order falls to the name", map[string]string{"a": "fail", "a:b": "fail"}, []string{"a:b: risk input(s) missing", "a: real", "a:b: other"}, "a: real"},
		{"operation ranks last", map[string]string{"operation": "fail", "zzz": "fail"}, []string{"operation: o", "zzz: z"}, "zzz: z"},
		{"operation alone", map[string]string{"operation": "fail"}, []string{"operation: o"}, "operation: o"},
		{"passing checks are ignored", map[string]string{"wire": "pass", "chain": "fail"}, []string{"wire: w", "chain: c"}, "chain: c"},
		{"failing check beats earlier reasons", map[string]string{"wire": "fail"}, []string{"audience: x", "wire: y"}, "wire: y"},
		{"risk noise of a failing check is skipped", map[string]string{"wire": "fail"}, []string{"wire: risk input(s) missing", "wire: real"}, "wire: real"},
		{"no reason of the failing check: first non-noise", map[string]string{"wire": "fail"}, []string{noise, "other: z"}, "other: z"},
		{"no failing check: first non-noise", nil, []string{noise, "y: real"}, "y: real"},
		{"only noise: the first reason", nil, []string{"a: risk input(s) missing", "b: risk input(s) missing"}, "a: risk input(s) missing"},
		{"a single noise reason", nil, []string{noise}, noise},
		{"nothing at all", nil, nil, "denied"},
	}
	for _, c := range cases {
		if got := executionDecisiveReason(AuthorizeResult{Checks: c.checks, Reasons: c.reasons}); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestL14AuthorizeExecutionForwardsK1(t *testing.T) {
	k := g01Keyset(t)
	g := g01Grant(t, k.principal, k.agent, nil, map[string]any{"type": "spiffe_bound", "spiffe_id": "spiffe://example.org/agent"})
	p := g01Act(t, g, []map[string]any{g}, k.agent, "", g01Now, 1, nil)
	_, _, op, opts := l14Exec(t, nil)
	opts.Grant = g
	if d := AuthorizeExecution(p, op, opts); d.Allow {
		t.Fatalf("a K1 caveat without K1 input must refuse: %+v", d)
	}
	opts.State = NewMemoryStateStore()
	opts.K1 = &K1Input{SpiffeID: "spiffe://example.org/agent"}
	if d := AuthorizeExecution(p, op, opts); !d.Allow {
		t.Fatalf("a satisfied K1 caveat must allow: %+v", d)
	}
}
