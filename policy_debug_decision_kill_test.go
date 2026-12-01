package pca

import "testing"

func TestCounterfactualDeltaJSONMembers(t *testing.T) {
	if m := (CounterfactualDelta{}).JSON(); len(m) != 0 {
		t.Fatalf("an empty delta has no members: %v", m)
	}
	rf, now := 0.25, 1234.0
	m := CounterfactualDelta{Label: "calm", Risk: map[string]any{"taint": 0.0}, Budget: map[string]any{"b": 1.0}, RFloor: &rf, Now: &now,
		CaveatContext: map[string]any{"c": 1.0}, HumanCosign: true}.JSON()
	if m["label"] != "calm" || m["rFloor"] != rsN(rf) || m["now"] != rsN(now) || m["humanCosign"] != true {
		t.Fatalf("members: %v", m)
	}
	for _, k := range []string{"risk", "budget", "caveatContext"} {
		if m[k] == nil {
			t.Errorf("%s missing", k)
		}
	}
	if len(m) != 7 {
		t.Fatalf("unexpected members: %v", m)
	}
	full := CounterfactualDelta{HumanCosign: true, HumanCosignFull: true}.JSON()
	if hc, _ := full["humanCosign"].(map[string]any); hc["full"] != true {
		t.Fatalf("full co-sign: %v", full)
	}
	if only := (CounterfactualDelta{Now: &now}).JSON(); len(only) != 1 || only["now"] != rsN(now) {
		t.Fatalf("now only: %v", only)
	}
}

// An empty plan has no goal node: the explanation keeps the worst-case semantic distance instead of reading the last node.
func TestExplainPolicyDecisionEmptyPlanKeepsWorstDistance(t *testing.T) {
	valid := 0
	baseEachOrdered(t, "ref-decide-java.json.gz", func(c *baseCase) {
		in := map[string]any{}
		for k, v := range vecObj(c.Args[0]) {
			in[k] = v
		}
		in["plan"] = []any{}
		in["risk"] = map[string]any{}
		if e := ExplainPolicyDecision(in); e.EnvelopeValid {
			valid++
			if e.Risk.Inputs.SemanticDistance != 1 {
				t.Fatalf("%s: semantic distance %v", c.Name, e.Risk.Inputs.SemanticDistance)
			}
		}
	})
	if valid < 100 {
		t.Fatalf("only %d cases carried a valid envelope", valid)
	}
}
