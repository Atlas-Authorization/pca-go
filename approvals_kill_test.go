package pca

import (
	"fmt"
	"math"
	"testing"
)

// approvals.go approvalJSString: nil, objects and arrays are JSON text, not Go's default formatting.
func TestApprovalJSStringStructured(t *testing.T) {
	if got := approvalJSString(nil); got != "null" {
		t.Fatalf("nil: %q", got)
	}
	for _, v := range []any{map[string]any{"a": float64(1)}, []any{float64(1), "x"}} {
		got := approvalJSString(v)
		if got != approvalJSStringify(v) || got == fmt.Sprint(v) {
			t.Fatalf("%v: %q", v, got)
		}
	}
}

// approvals.go approvalFormatLimit: the period is whole days, hours or minutes.
func TestApprovalFormatLimitPeriods(t *testing.T) {
	const h = int64(3_600_000)
	for want, ms := range map[string]int64{
		"$5/30h": 30 * h, "$5/2d": 48 * h, "$5/1d": 24 * h, "$5/23h": 23 * h, "$5/1h": h,
		"$5/30m": h / 2, "$5/2m": 120_000, "$5": 0,
	} {
		if got := approvalFormatLimit(ParsedLimit{Amount: 5, Unit: "usd", PeriodMs: ms}); got != want {
			t.Fatalf("%d ms: got %q want %q", ms, got, want)
		}
	}
}

// approvals.go approvalSummarizeParams: at most the first four members are shown.
func TestApprovalSummarizeParamsCap(t *testing.T) {
	two := map[string]any{"a": float64(1), "b": float64(2)}
	if got := approvalSummarizeParams(two, ""); got != "a=1, b=2" {
		t.Fatalf("%q", got)
	}
	six := map[string]any{"a": float64(1), "b": float64(2), "c": float64(3), "d": float64(4), "e": float64(5), "f": float64(6)}
	if got := approvalSummarizeParams(six, ""); got != "a=1, b=2, c=3, d=4" {
		t.Fatalf("%q", got)
	}
	four := map[string]any{"a": float64(1), "b": float64(2), "c": float64(3), "d": float64(4)}
	if got := approvalSummarizeParams(four, ""); got != "a=1, b=2, c=3, d=4" {
		t.Fatalf("%q", got)
	}
}

// approvals.go approvalRisk: a dollar budget scales a finite amount by kappa; anything else uses the action's blast radius.
func TestApprovalRiskDollarScaling(t *testing.T) {
	mk := func(kappa float64) *FacadeAgent {
		return &FacadeAgent{Policy: &CompiledPolicy{
			BudgetModel: "dollars",
			RiskPolicy:  map[string]any{"kappa": jsNumber(kappa)},
			Actions:     []CatalogAction{{Verb: "pay", AmountField: "amt", BlastRadius: 0.3}},
		}}
	}
	if got := approvalRisk(mk(100), "pay", map[string]any{"amt": float64(50)}); got != 0.5 {
		t.Fatalf("scaled: %v", got)
	}
	if got := approvalRisk(mk(100), "pay", map[string]any{"amt": float64(500)}); got != 1 {
		t.Fatalf("clamped: %v", got)
	}
	if got := approvalRisk(mk(100), "pay", map[string]any{"amt": "not a number"}); got != 0.3 {
		t.Fatalf("NaN amount: %v", got)
	}
	if got := approvalRisk(mk(100), "pay", map[string]any{"amt": math.Inf(1)}); got != 0.3 {
		t.Fatalf("infinite amount: %v", got)
	}
	if got := approvalRisk(mk(0), "pay", map[string]any{"amt": float64(50)}); got != 0.3 {
		t.Fatalf("zero kappa: %v", got)
	}
}

// approvals.go ApproveClass: without a clock the wall clock is used.
func TestApproveClassWallClock(t *testing.T) {
	a, err := ApproveClass([]string{"b", "a"}, ApproveClassOptions{TTLMs: 1000, By: "x"})
	if err != nil || a.GrantedAt <= 0 || len(a.Verbs) != 2 {
		t.Fatalf("%+v %v", a, err)
	}
}
