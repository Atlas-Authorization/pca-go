package pca

import (
	"encoding/json"
	"testing"
	"time"
)

func TestP8xGwDecodeURIComponentResults(t *testing.T) {
	for in, want := range map[string]string{
		"%C3%A9":             "é",
		"%E0%A0%80":          "ࠀ",
		"%E2%82%AC":          "€",
		"%F0%9F%98%80":       "\U0001F600",
		"a%2Fb":              "a/b",
		"plain":              "plain",
		"%F0%9F%98%80%41end": "\U0001F600Aend",
	} {
		if got, ok := gwDecodeURIComponent(in); !ok || got != want {
			t.Errorf("gwDecodeURIComponent(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
	// every failure path returns the empty string with false
	for _, in := range []string{"%zz", "%80", "%FF", "%E2%28%A1", "%C3", "%E2%82", "%C3%zz", "%C3%41"} {
		if got, ok := gwDecodeURIComponent(in); ok || got != "" {
			t.Errorf("gwDecodeURIComponent(%q) = %q %v, want empty/false", in, got, ok)
		}
	}
}

func TestP8xGwStatusesTaintGateIsReported(t *testing.T) {
	st := gwStatuses(Verdict{Checks: map[string]bool{"taint_gate": true, "chain": false}}, "pass")
	if st["taint_gate"] != "pass" || st["cap_chain"] != "fail" || st["revocation"] != "pass" {
		t.Fatalf("pass: %v", st)
	}
	st = gwStatuses(Verdict{Checks: map[string]bool{"taint_gate": false}}, "not-enforced")
	if st["taint_gate"] != "fail" {
		t.Fatalf("fail: %v", st)
	}
	st = gwStatuses(Verdict{Checks: map[string]bool{}}, "not-enforced")
	if st["taint_gate"] != "not-enforced" {
		t.Fatalf("absent: %v", st)
	}
}

func TestP8xGwVerifyRejectedRevocationMarksCheckFail(t *testing.T) {
	p, grant := l7zGwVerifyBase(t)
	o := &GatewayOptions{Audience: killFixAud, InsecureSkipPlanRootCheck: true,
		Revocation: func(_, _ map[string]any, _ int64) (GatewayHookResult, error) {
			return GatewayHookResult{Enforced: true, OK: false}, nil
		}}
	v, _, _ := gwVerify(p, grant, o, killFixNow)
	if v.Allow || v.Checks["revocation"] != "fail" {
		t.Fatalf("%+v", v)
	}
}

// the full policy's own refusals map onto the gateway's codes
func TestP8xGatewayFullPolicyOperationFailureIsInsufficientCapability(t *testing.T) {
	o, req := p8xFullGateway(t)
	old := authorizeParamsDigest
	defer func() { authorizeParamsDigest = old }()
	authorizeParamsDigest = func(any) (string, error) { return "other-digest", nil }
	d := GatewayAuthorize(req, o)
	if d.Allow || d.Code != "insufficient-capability" || d.Status != 403 || d.PolicyVerdict["allow"] != false {
		t.Fatalf("%+v", d)
	}
}

func TestP8xGatewayFullPolicyCoreWireFailureIsVerifyFailed(t *testing.T) {
	o, req := p8xFullGateway(t)
	defer func() { authorizeCoreHook = nil }()
	authorizeCoreHook = func(core *Verdict) {
		core.Checks["wire"] = false
		core.Reason = "hooked wire failure"
	}
	d := GatewayAuthorize(req, o)
	if d.Allow || d.Code != "verify-failed" || d.Status != 401 || d.Reason != "hooked wire failure" {
		t.Fatalf("%+v", d)
	}
}

// with no injected clock the gateway judges the proof against the system clock
func TestP8xGatewayUsesSystemClockWhenNoneInjected(t *testing.T) {
	o, _ := gwWorkerSignedFixture(t)
	g := killFixGrant(t)
	binding, err := GatewayRequestBinding(GatewayRequest{Method: "POST", Path: "/orders", Query: new(string)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := killFixPCActn(t, g, killAction{Params: binding}, killActIat(time.Now().UnixMilli()-1000))
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	o.Gateway.Now = nil
	o.Gateway.ResolveGrant = func(any, map[string]any) map[string]any { return g.Grant }
	o.Gateway.ReplayGuard = GatewayMemoryReplayGuard(10, func() float64 { return float64(time.Now().UnixMilli()) })
	req := GatewayRequest{Method: "POST", Path: "/orders", Query: new(string), Headers: map[string]any{"PCA-Action": B64u(raw)}}
	if d := GatewayAuthorize(req, &o.Gateway); !d.Allow {
		t.Fatalf("%+v", d)
	}
}
