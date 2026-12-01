package pca

import (
	"fmt"
	"math"
	"testing"
)

// harness.go harnessJSRound is Math.round: ties go toward +Infinity.
func TestN1xHarnessJSRound(t *testing.T) {
	for in, want := range map[float64]float64{0.5: 1, 2.5: 3, 2.4: 2, 2.6: 3, -0.5: 0, -1.5: -1, -2.6: -3, 0: 0} {
		if got := harnessJSRound(in); got != want {
			t.Errorf("round(%v)=%v want %v", in, got, want)
		}
	}
}

// harness.go harnessPolF: an absent or non-numeric policy field is NaN, never zero.
func TestN1xHarnessPolF(t *testing.T) {
	p := map[string]any{"a": jsNumber(2), "s": "x"}
	if got := harnessPolF(p, "a"); got != 2 {
		t.Errorf("present: %v", got)
	}
	for _, k := range []string{"missing", "s"} {
		if got := harnessPolF(p, k); !math.IsNaN(got) {
			t.Errorf("%s: %v", k, got)
		}
	}
}

func n1xHarnessAt(b, asOf float64, nodes ...map[string]any) *Harness {
	o := hkOpts(nodes, b)
	o.Budget["asOf"] = asOf
	o.Now = func() float64 { return 1000 }
	h, err := NewHarness(o)
	if err != nil {
		panic(err)
	}
	return h
}

// harness.go Step: a budget exactly equal to the action's cost covers it (and is spent down to zero).
func TestN1xHarnessStepBudgetEqualToCost(t *testing.T) {
	rich := n1xHarnessAt(1e6, 1000, hkNode("n"))
	out := hkStep(rich, "n")
	if out["ok"] != true {
		t.Fatalf("setup: %v", out)
	}
	r := jsF(out["risk"].(map[string]any)["r"])
	c := RiskCost(r, harnessPolF(rich.policy, "kappa"))
	exact := n1xHarnessAt(c, 1000, hkNode("n"))
	out = hkStep(exact, "n")
	if out["ok"] != true {
		t.Fatalf("a budget equal to the cost %v was refused: %v", c, out)
	}
	if b := jsF(exact.Budget()["B"]); b != 0 {
		t.Errorf("budget left %v", b)
	}
}

// harness.go Step: a strong-tier action is not metered, but the budget is still leaked to now and committed.
func TestN1xHarnessStepStrongTierCommitsLeakedBudget(t *testing.T) {
	h := n1xHarnessAt(10, 0, hkNode("n"))
	h.policy["theta1"], h.policy["theta2"] = 0.0, 0.0 // every positive risk needs the strong tier
	out := hkStep(h, "n")
	if out["ok"] != true || fmt.Sprint(out["risk"].(map[string]any)["t"]) != "3" {
		t.Fatalf("setup: %v", out)
	}
	if as := jsF(h.Budget()["asOf"]); as != 1000 {
		t.Errorf("asOf %v, want the leak time 1000", as)
	}
}
