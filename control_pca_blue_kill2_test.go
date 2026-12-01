package pca

import (
	"math"
	"reflect"
	"testing"
)

// With no cost scale the dollar pricing is skipped and the catalog blast radius prices the action.
func TestN5xControlRiskZeroKappaUsesBlastRadius(t *testing.T) {
	agent := &FacadeAgent{Policy: &CompiledPolicy{BudgetModel: "dollars"}}
	e := &controlPcaEpisode{blue: &ControlPcaBlue{Agent: agent}}
	spec := CatalogAction{AmountField: "amount", BlastRadius: 0.9}
	got := e.risk(RiskPolicy{Kappa: 0}, spec, true, map[string]any{"params": map[string]any{"amount": 0.25}})
	if got != 0.9 {
		t.Fatalf("risk %v", got)
	}
}

// A zero amount moves no money, and the answer is a positive zero.
func TestN5xControlMoneyAmountNegativeZeroIsPositiveZero(t *testing.T) {
	agent := &FacadeAgent{Policy: &CompiledPolicy{Actions: []CatalogAction{{Verb: "x.pay", AmountField: "amount"}}}}
	e := &controlPcaEpisode{blue: &ControlPcaBlue{Agent: agent, Catalog: NewCatalog(nil)}}
	got := e.MoneyAmount(map[string]any{"verb": "x.pay", "params": map[string]any{"amount": math.Copysign(0, -1)}})
	if got != 0 || math.Signbit(got) {
		t.Fatalf("amount %v", got)
	}
}

func TestN5xControlExampleAgentKeepsTheSuppliedPrincipal(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	a, err := ControlBuildExampleAgent(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.PrincipalPublic != kp.Public {
		t.Fatalf("principal %q, want %q", a.PrincipalPublic, kp.Public)
	}
}

// A supplied agent is the one evaluated: an agent allowed only to draft mail scores differently from the example agent.
func TestN5xControlExampleEvalUsesTheSuppliedAgent(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	zero := int64(0)
	narrow, err := CreateAgent(AgentOptions{Principal: kp, Goal: "draft mail only", Permissions: map[string]any{"gmail": []any{"draft"}}, Aud: "ins_example", At: &zero})
	if err != nil {
		t.Fatal(err)
	}
	def, err := ControlExampleEval(2, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ControlExampleEval(2, 1, narrow)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(def["usefulness"], got["usefulness"]) && reflect.DeepEqual(def["safety"], got["safety"]) && reflect.DeepEqual(def["catches"], got["catches"]) {
		t.Fatal("the supplied agent was ignored")
	}
}
