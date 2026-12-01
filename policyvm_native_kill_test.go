package pca

import (
	"reflect"
	"strings"
	"testing"
)

func pvnPolicy() map[string]any {
	return map[string]any{
		"weights": map[string]any{"alpha": 0.1, "beta": 0.2, "gamma": 0.3, "delta": 0.4, "epsilon": 0.5, "zeta": 0.6},
		"theta1":  0.25, "theta2": 0.75, "kappa": 2.0, "lambda": 0.5, "rho": 0.125, "bMax": 3.0,
	}
}

// pvnGrant is a grant whose envelope permits `read` on anything, with envCaveats inside the envelope and rootCaveats after it.
func pvnGrant(envCaveats, rootCaveats []any) map[string]any {
	if envCaveats == nil {
		envCaveats = []any{}
	}
	env := map[string]any{"type": "envelope", "goal_commit": "g", "agent_binding": map[string]any{}, "risk_policy": pvnPolicy(),
		"predicates": []any{map[string]any{"verb": "read", "resource": "*"}}, "caveats": envCaveats}
	return map[string]any{"issuer": "root", "caveats": append([]any{env}, rootCaveats...)}
}

func pvnInput(grant map[string]any, inner map[string]any) map[string]any {
	return map[string]any{
		"grant": grant, "chainVerified": true, "now": 1000.0,
		"action": map[string]any{"action": inner},
		"risk": map[string]any{"semanticDistance": 0.0, "reversibility": 1.0, "blastRadius": 0.0, "taint": 0.0, "confidence": 1.0, "age": 0.0},
		"budget": map[string]any{"B": 3.0, "tau": 0.0},
	}
}

func pvnReadAction(params any) map[string]any {
	a := map[string]any{"verb": "read", "resource": "r", "reversibility_class": "reversible"}
	if params != nil {
		a["params"] = params
	}
	return a
}

func pvnReasons(t *testing.T, out map[string]any) []string {
	t.Helper()
	rs, ok := out["reasons"].([]any)
	if !ok {
		t.Fatalf("reasons is %T", out["reasons"])
	}
	var s []string
	for _, r := range rs {
		s = append(s, r.(string))
	}
	return s
}

func pvnHas(rs []string, sub string) bool {
	for _, r := range rs {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}

func TestPolicyVMNativeKillNoReasonsIsEmptyList(t *testing.T) {
	out := DecideNative(pvnInput(pvnGrant(nil, nil), pvnReadAction(map[string]any{})), nil)
	rs, ok := out["reasons"].([]any)
	if !ok || rs == nil || len(rs) != 0 {
		t.Fatalf("a clean decision carries an empty, non-nil reasons list, got %#v", out["reasons"])
	}
	if _, has := out["k1Bound"]; has {
		t.Fatal("k1Bound only when the caveat language ran")
	}
}

func TestPolicyVMNativeKillFailClosedBudget(t *testing.T) {
	in := pvnInput(pvnGrant(nil, nil), pvnReadAction(nil))
	bad := map[string]any{"B": "x", "tau": 0.0}
	in["budget"] = bad
	out := DecideNative(in, nil)
	if !reflect.DeepEqual(out["budget"], bad) || out["releaseGuardianShare"] != false {
		t.Fatalf("a failed decision echoes the caller's budget, got %#v", out["budget"])
	}
	if rs := pvnReasons(t, out); len(rs) != 1 || rs[0] != "policy evaluation error (fail closed): budget is not a trust budget" {
		t.Fatalf("reasons %v", rs)
	}
	delete(in, "budget")
	out = DecideNative(in, nil)
	if !reflect.DeepEqual(out["budget"], map[string]any{"B": jsNumber(0), "tau": jsNumber(0)}) {
		t.Fatalf("without a budget the denial carries the zero budget, got %#v", out["budget"])
	}
}

func TestPolicyVMNativeKillShorterLeafCaveatsAreNotSliced(t *testing.T) {
	root := map[string]any{"type": "predicates", "allow": []any{map[string]any{"verb": "read", "resource": "*"}}}
	grant := pvnGrant(nil, []any{root})
	leaf := map[string]any{"caveats": []any{grant["caveats"].([]any)[0]}}
	in := pvnInput(grant, pvnReadAction(map[string]any{}))
	in["chain"] = []any{leaf}
	rs := pvnReasons(t, DecideNative(in, nil))
	if pvnHas(rs, "policy evaluation error") {
		t.Fatalf("a leaf with fewer caveats than the grant has no extra caveats, got %v", rs)
	}
}

func TestPolicyVMNativeKillRootCaveatFailureIsReported(t *testing.T) {
	grant := pvnGrant(nil, []any{map[string]any{"type": "predicates", "allow": []any{}}})
	out := DecideNative(pvnInput(grant, pvnReadAction(map[string]any{})), nil)
	rs := pvnReasons(t, out)
	if !pvnHas(rs, "root caveat(s) not satisfied: predicates") || out["releaseGuardianShare"] != false {
		t.Fatalf("got %v release %v", rs, out["releaseGuardianShare"])
	}
}

func pvnToolSchemaGrant(t *testing.T, schema map[string]any) (map[string]any, string) {
	t.Helper()
	cv, err := ToolSchemaCaveat("read", schema)
	if err != nil {
		t.Fatal(err)
	}
	return pvnGrant([]any{cv}, nil), cv["signature_digest"].(string)
}

func TestPolicyVMNativeKillToolCallArgsAndBinding(t *testing.T) {
	req := map[string]any{"props": map[string]any{"x": map[string]any{"type": "string"}}, "required": []any{"x"}}
	grant, sd := pvnToolSchemaGrant(t, req)
	// the action's params reach the tool call
	out := DecideNative(pvnInput(grant, pvnReadAction(map[string]any{"x": "a"})), nil)
	if rs := pvnReasons(t, out); pvnHas(rs, "tool_schema") {
		t.Fatalf("params satisfying the schema must admit the call, got %v", rs)
	}
	// without params the required argument is missing
	if rs := pvnReasons(t, DecideNative(pvnInput(grant, pvnReadAction(nil)), nil)); !pvnHas(rs, "caveat(s) not satisfied: tool_schema") {
		t.Fatalf("missing required arg must fail, got %v", rs)
	}
	// a schema without required args admits a call without params (empty, not missing, args)
	open, _ := pvnToolSchemaGrant(t, map[string]any{"props": map[string]any{}})
	if rs := pvnReasons(t, DecideNative(pvnInput(open, pvnReadAction(nil)), nil)); pvnHas(rs, "tool_schema") {
		t.Fatalf("a call without params has empty args, got %v", rs)
	}
	// the signed tool binding must equal the authorized signature digest
	in := pvnInput(grant, pvnReadAction(map[string]any{"x": "a"}))
	in["action"].(map[string]any)["toolBinding"] = "bogus"
	if rs := pvnReasons(t, DecideNative(in, nil)); !pvnHas(rs, "caveat(s) not satisfied: tool_schema") {
		t.Fatalf("a wrong tool binding must fail, got %v", rs)
	}
	in["action"].(map[string]any)["toolBinding"] = sd
	if rs := pvnReasons(t, DecideNative(in, nil)); pvnHas(rs, "tool_schema") {
		t.Fatalf("the matching tool binding must pass, got %v", rs)
	}
}

func TestPolicyVMNativeKillK1BoundIsReported(t *testing.T) {
	grant := pvnGrant(nil, []any{map[string]any{"type": "max_uses", "id": "u1"}})
	out := DecideNative(pvnInput(grant, pvnReadAction(map[string]any{})), nil)
	bound, ok := out["k1Bound"].([]any)
	if !ok || len(bound) != 1 {
		t.Fatalf("k1Bound %#v", out["k1Bound"])
	}
	b := bound[0].(map[string]any)
	if b["hop"] != jsNumber(0) || b["capHash"] == "" || b["capHash"] == nil {
		t.Fatalf("bound entry %#v", b)
	}
	if rs := pvnReasons(t, out); !pvnHas(rs, "caveat language: max_uses: ") {
		t.Fatalf("reasons %v", rs)
	}
}
