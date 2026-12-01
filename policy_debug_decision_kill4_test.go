package pca

import "testing"

// p6xSemanticDistance runs the explanation over every decide-corpus case with a valid envelope after setting the given fields
// and asserts the resolved semantic distance.
func p6xSemanticDistance(t *testing.T, over map[string]any, want float64) {
	t.Helper()
	valid := 0
	baseEachOrdered(t, "ref-decide-java.json.gz", func(c *baseCase) {
		in := map[string]any{}
		for k, v := range vecObj(c.Args[0]) {
			in[k] = v
		}
		delete(in, "goalNodeId")
		delete(in, "nodeId")
		for k, v := range over {
			in[k] = v
		}
		if e := ExplainPolicyDecision(in); e.EnvelopeValid {
			valid++
			if e.Risk.Inputs.SemanticDistance != want {
				t.Fatalf("%s: semantic distance %v, want %v", c.Name, e.Risk.Inputs.SemanticDistance, want)
			}
		}
	})
	if valid < 100 {
		t.Fatalf("only %d cases carried a valid envelope", valid)
	}
}

func p6xPlan3() []any {
	return []any{map[string]any{"id": "a"}, map[string]any{"id": "b"}, map[string]any{"id": "c"}}
}

func TestP6xExplainNullSemanticDistanceIsDerivedFromThePlan(t *testing.T) {
	p6xSemanticDistance(t, map[string]any{"plan": p6xPlan3(), "nodeId": "b", "risk": map[string]any{"semanticDistance": nil}}, 0.5)
}

func TestP6xExplainSingleNodePlanIsItsOwnGoal(t *testing.T) {
	p6xSemanticDistance(t, map[string]any{"plan": []any{map[string]any{"id": "a"}}, "nodeId": "a", "risk": map[string]any{}}, 0)
}

func TestP6xExplainWithoutANodeIdKeepsTheWorstDistance(t *testing.T) {
	plan := []any{map[string]any{}, map[string]any{"id": "m"}, map[string]any{"id": "g"}}
	p6xSemanticDistance(t, map[string]any{"plan": plan, "goalNodeId": "m", "risk": map[string]any{}}, 1)
}
