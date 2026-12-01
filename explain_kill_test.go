package pca

import "testing"

func TestL4ExplainCapChainPinpointWithoutAChain(t *testing.T) {
	if got := xpCapChainPinpoint(map[string]any{}); got.detail != "cap_chain is not an array" {
		t.Fatalf("got %q", got.detail)
	}
}

func TestL4ExplainCaveatRemedyNamesAMissingMemberAsUndefined(t *testing.T) {
	got := xpCaveatRemedy("expires", xpRest{m: map[string]any{}})
	want := "the grant expired at undefined (epoch ms); obtain a fresh grant or re-mint with a later 'expires'."
	if got != want {
		t.Fatalf("got %q", got)
	}
}

func TestL4ExplainCaveatDetailWithAOneCharacterSummary(t *testing.T) {
	r := xpRest{keys: []string{""}, m: map[string]any{"": ""}}
	if got := xpCaveatDetail("t", r, true); got != "t(=) held" {
		t.Fatalf("got %q", got)
	}
}

func TestL4ExplainRiskBandNeedsBothThresholds(t *testing.T) {
	if got := xpRiskBand(xpInt(1), xpUndef, xpInt(5), xpInt(2)); got != "effective tier t=2" {
		t.Fatalf("theta1 missing: %q", got)
	}
	if got := xpRiskBand(xpInt(1), xpInt(5), xpUndef, xpInt(2)); got != "effective tier t=2" {
		t.Fatalf("theta2 missing: %q", got)
	}
}

func TestL4ExplainEvalCaveatSeesTheActionContext(t *testing.T) {
	cv := map[string]any{"type": "predicates", "allow": []any{map[string]any{"verb": "pay", "resource": "orders/1"}}}
	actionCtx := map[string]any{"action": map[string]any{"verb": "pay", "resource": "orders/1"}}
	if !xpEvalCaveat(cv, map[string]any{}, actionCtx) {
		t.Fatal("the predicate matches the action")
	}
	other := map[string]any{"action": map[string]any{"verb": "refund", "resource": "orders/1"}}
	if xpEvalCaveat(cv, map[string]any{}, other) {
		t.Fatal("the predicate does not match another verb")
	}
}

// A decision without a risk value is costed as risk 1 (the worst case), not as risk 0.
func TestL4ExplainDecisionCostsAMissingRiskAsOne(t *testing.T) {
	decision := map[string]any{"admit": false, "needStepUp": false, "releaseGuardianShare": false,
		"requiredThreshold": map[string]any{"t": xpInt(3), "proof": "human", "optimisticAllowed": false},
		"budget":            map[string]any{"B": xpInt(0), "tau": xpInt(0), "asOf": xpInt(0)}, "reasons": []any{}}
	env := map[string]any{"predicates": []any{}, "risk_policy": map[string]any{"kappa": jsNumber(2), "theta1": jsNumber(0.1), "theta2": jsNumber(0.5)}}
	res, err := ExplainDecision(nil, decision, map[string]any{"envelope": env})
	if err != nil {
		t.Fatal(err)
	}
	adm, _ := res["admission"].(map[string]any)
	if f, ok := jsNum(adm["cost"]); !ok || f != 2 {
		t.Fatalf("cost %v in %v", adm["cost"], adm)
	}
}

// A signed tool binding is handed to the tool_schema evaluator: a caveat that authorizes no signature refuses it.
func TestL4bExplainEvalCaveatPassesTheToolBinding(t *testing.T) {
	cv := g14tsCaveat(t, "t", map[string]any{"props": map[string]any{}})
	ctx := map[string]any{"action": map[string]any{"verb": "t", "params": map[string]any{}}}
	if !xpEvalCaveat(cv, map[string]any{}, ctx) {
		t.Fatal("no binding: admitted")
	}
	ctx["toolBinding"] = "sha256:other"
	if xpEvalCaveat(cv, map[string]any{}, ctx) {
		t.Fatal("a binding the caveat does not authorize was admitted")
	}
}
