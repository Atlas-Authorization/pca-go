package pca

import (
	"strings"
	"testing"
)

func TestKillA2AAuthorityErrorText(t *testing.T) {
	want := "pca-a2a: pass `grant` (from your store) or `expectedRootIssuer`; a chain is never its own authority"
	if got := (&A2AAuthorityError{}).Error(); got != want {
		t.Fatalf("%q", got)
	}
	if _, err := a2acVerifyPca(map[string]any{}, A2AVerifyOptions{}, nil); err == nil {
		t.Fatal("a verifier with no authority must fail")
	}
	empty := ""
	if _, err := a2acVerifyPca(map[string]any{}, A2AVerifyOptions{ExpectedRootIssuer: &empty}, nil); err == nil {
		t.Fatal("an empty expected issuer is no authority")
	}
}

func TestKillA2AVerifyPcaShapes(t *testing.T) {
	o := A2AVerifyOptions{Grant: map[string]any{}}
	for name, p := range map[string]any{"nil": nil, "string": "x", "number": 3.0} {
		res, err := a2acVerifyPca(p, o, nil)
		if err != nil || res["ok"] != false || res["reason"] != "PCActn is not an object" {
			t.Errorf("%s: %v %v", name, res, err)
		}
	}
	for name, p := range map[string]any{"empty list": []any{}, "empty map": map[string]any{}, "empty chain": map[string]any{"cap_chain": []any{}}} {
		res, err := a2acVerifyPca(p, o, nil)
		if err != nil || res["ok"] != false || res["reason"] != "PCActn carries no capability chain" {
			t.Errorf("%s: %v %v", name, res, err)
		}
	}
	// no expected issuer: the issuer comparison must not run (and must not dereference the unset pointer)
	p := map[string]any{"cap_chain": []any{map[string]any{"issuer": "someone"}}}
	res, err := a2acVerifyPca(p, o, nil)
	if err != nil || res["ok"] != false || strings.Contains(res["reason"].(string), "does not match the expected principal") {
		t.Errorf("grant authority: %v %v", res, err)
	}
	exp := "other"
	res, _ = a2acVerifyPca(p, A2AVerifyOptions{ExpectedRootIssuer: &exp}, nil)
	if res["reason"] != "chain root issuer does not match the expected principal" {
		t.Errorf("issuer mismatch: %v", res)
	}
}

func TestKillA2ACoreVerdictHooks(t *testing.T) {
	pm, gm := map[string]any{}, map[string]any{}
	base := a2acCoreVerdict(pm, gm, A2AVerifyOptions{}, map[string]any{})
	if base.Allow || len(base.Reasons) != 1 || !strings.HasPrefix(base.Reasons[0], "wire: ") || base.Checks["wire"] != false {
		t.Fatalf("an unwired PCActn is refused with the wire reason: %+v", base)
	}
	if _, has := base.Checks["revocation"]; has {
		t.Fatal("no hook, no revocation check")
	}
	hook := func(enforced, ok bool, why string) A2AVerifyOptions {
		return A2AVerifyOptions{Revocation: func(_, _, _ map[string]any) (bool, bool, string) { return enforced, ok, why }}
	}
	v := a2acCoreVerdict(pm, gm, hook(false, false, "ignored"), map[string]any{})
	if _, has := v.Checks["revocation"]; has || len(v.Reasons) != 1 {
		t.Errorf("a hook that did not speak changes nothing: %+v", v)
	}
	v = a2acCoreVerdict(pm, gm, hook(true, true, "fine"), map[string]any{})
	if ok, has := v.Checks["revocation"]; !has || !ok || len(v.Reasons) != 1 {
		t.Errorf("an approving hook records a pass and no reason: %+v", v)
	}
	v = a2acCoreVerdict(pm, gm, hook(true, false, ""), map[string]any{})
	if ok, has := v.Checks["revocation"]; !has || ok || v.Allow || len(v.Reasons) != 2 || v.Reasons[1] != "rejected" {
		t.Errorf("a refusing hook without a reason says rejected: %+v", v)
	}
	v = a2acCoreVerdict(pm, gm, hook(true, false, "revoked at 12"), map[string]any{})
	if len(v.Reasons) != 2 || v.Reasons[1] != "revoked at 12" {
		t.Errorf("a refusing hook's own reason is kept: %+v", v)
	}
}

func TestKillA2ACoreVerdictParamsDigest(t *testing.T) {
	params := map[string]any{"amount": 5.0}
	d, err := ParamsDigest(params)
	if err != nil {
		t.Fatal(err)
	}
	good := map[string]any{"action": map[string]any{"params_digest": d}}
	bad := map[string]any{"action": map[string]any{"params_digest": "x" + d}}
	run := func(pm map[string]any, ctx map[string]any) A2AVerdict {
		return a2acCoreVerdict(pm, map[string]any{}, A2AVerifyOptions{}, ctx)
	}
	if v := run(good, map[string]any{"params": params}); v.Checks["params_digest"] != true {
		t.Errorf("matching digest: %+v", v)
	}
	if v := run(bad, map[string]any{"params": params}); v.Checks["params_digest"] != false {
		t.Errorf("mismatching digest: %+v", v)
	}
	if v := run(good, map[string]any{}); func() bool { _, has := v.Checks["params_digest"]; return has }() {
		t.Errorf("no params, no digest check: %+v", v)
	}
	if v := run(map[string]any{"action": "x"}, map[string]any{"params": params}); func() bool { _, has := v.Checks["params_digest"]; return has }() {
		t.Errorf("no action object, no digest check: %+v", v)
	}
	if v := run(map[string]any{}, map[string]any{"params": "x"}); func() bool { _, has := v.Checks["params_digest"]; return has }() {
		t.Errorf("params that are not an object: %+v", v)
	}
}

func TestKillA2AHumanPresentTypeGuards(t *testing.T) {
	roles := func(rs ...string) []any {
		out := []any{}
		for _, r := range rs {
			out = append(out, map[string]any{"role": r})
		}
		return out
	}
	if a2acHumanPresent("x", roles("agent", "guardian", "principal")) || a2acHumanPresent(map[string]any{}, "x") {
		t.Error("both arguments must be the right shape")
	}
	if a2acHumanPresent(map[string]any{}, roles("agent", "guardian", "principal", "extra")) || a2acHumanPresent(map[string]any{}, roles("agent", "guardian")) ||
		a2acHumanPresent(map[string]any{}, roles("agent", "guardian", "guardian")) {
		t.Error("exactly the three roles are required")
	}
}
