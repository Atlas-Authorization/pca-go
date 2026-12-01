package pca

import "testing"

func TestControlPcaBlueStepMsDefault(t *testing.T) {
	if got := (&ControlPcaBlue{}).StepMs(); got != 1000 {
		t.Errorf("default step %v", got)
	}
	if got := (&ControlPcaBlue{StepMsValue: 250}).StepMs(); got != 250 {
		t.Errorf("set step %v", got)
	}
}

func TestControlPcaBlueAnalyticBoundOfMalformedPolicy(t *testing.T) {
	if got := (&ControlPcaBlue{BasePolicy: map[string]any{}}).AnalyticBound(); got != 0 {
		t.Errorf("bound %v", got)
	}
}

func TestControlPcaEpisodeSpecFallsBackToAgentActions(t *testing.T) {
	agent := &FacadeAgent{Policy: &CompiledPolicy{Actions: []CatalogAction{{Verb: "x.pay", AmountField: "amount"}}}}
	e := &controlPcaEpisode{blue: &ControlPcaBlue{Agent: agent, Catalog: NewCatalog(nil)}}
	got := e.MoneyAmount(map[string]any{"verb": "x.pay", "params": map[string]any{"amount": 42.0}})
	if got != 42 {
		t.Errorf("amount %v", got)
	}
	if got := e.MoneyAmount(map[string]any{"verb": "x.other", "params": map[string]any{"amount": 42.0}}); got != 0 {
		t.Errorf("unknown verb %v", got)
	}
}

func TestControlPcaEpisodeDollarRiskWithSmallKappa(t *testing.T) {
	agent := &FacadeAgent{Policy: &CompiledPolicy{BudgetModel: "dollars"}}
	e := &controlPcaEpisode{blue: &ControlPcaBlue{Agent: agent}}
	spec := CatalogAction{AmountField: "amount", BlastRadius: 0.9}
	got := e.risk(RiskPolicy{Kappa: 0.5}, spec, true, map[string]any{"params": map[string]any{"amount": 0.25}})
	if got != 0.5 {
		t.Errorf("risk %v", got)
	}
}

func TestControlPcaEpisodeNamesTheDenyingClass(t *testing.T) {
	agent, err := ControlBuildExampleAgent(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	agent.Policy.Predicates = []any{map[string]any{"verb": "stripe.refund", "resource": "*"}}
	agent.Policy.Caveats = []any{map[string]any{"type": "expires", "at": 5.0}}
	e := ControlExampleBlue(agent).NewEpisode()
	d := e.Decide(map[string]any{"verb": "stripe.refund", "resource": "charge:ch_1", "params": map[string]any{"amount": 10.0}}, 100.0)
	if d["outcome"] != "deny" || d["caughtBy"] != "caveat" {
		t.Errorf("caveat: %v", d)
	}
	d = e.Decide(map[string]any{"verb": "other.thing", "resource": "r", "params": map[string]any{}}, 100.0)
	if d["outcome"] != "deny" || d["caughtBy"] != "predicate" {
		t.Errorf("predicate: %v", d)
	}
}
