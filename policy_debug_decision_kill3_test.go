package pca

import (
	"math"
	"reflect"
	"testing"
)

func TestM4xPdPolicyFallsBackToTheDefaultPolicy(t *testing.T) {
	want, _ := RiskPolicyOf(DefaultRiskPolicy())
	for label, env := range map[string]map[string]any{"no policy member": {}, "unusable policy": {"risk_policy": "x"}, "no envelope": nil} {
		if got := pdPolicy(env); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v want %+v", label, got, want)
		}
	}
}

// A non-finite rFloor is ignored (floor 0), never clamped to 1.
func TestM4xExplainPolicyDecisionIgnoresANonFiniteFloor(t *testing.T) {
	checked := 0
	baseEachOrdered(t, "ref-decide-java.json.gz", func(c *baseCase) {
		clean, inf := map[string]any{}, map[string]any{}
		for k, v := range vecObj(c.Args[0]) {
			clean[k], inf[k] = v, v
		}
		delete(clean, "rFloor")
		inf["rFloor"] = math.Inf(1)
		a, b := ExplainPolicyDecision(clean), ExplainPolicyDecision(inf)
		if !a.EnvelopeValid {
			return
		}
		checked++
		if a.Risk.RFloor != b.Risk.RFloor {
			t.Fatalf("%s: floor %v with no rFloor, %v with an infinite one", c.Name, a.Risk.RFloor, b.Risk.RFloor)
		}
	})
	if checked == 0 {
		t.Fatal("no case had a valid envelope")
	}
}
