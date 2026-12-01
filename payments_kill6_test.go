package pca

import (
	"math"
	"testing"
)

func p7xBuild(t *testing.T, over map[string]any) error {
	t.Helper()
	in := paySpreadObj(payKill2Base(t))
	for k, v := range over {
		in[k] = v
	}
	_, err := BuildPaymentMandate(in)
	return err
}

func TestP7xMandateValidationBounds(t *testing.T) {
	const capMsg = "perTransactionCap (X) must be a finite number > 0"
	for name, x := range map[string]any{"zero": jsNumber(0), "negative": jsNumber(-1), "infinite": math.Inf(1), "NaN": math.NaN()} {
		n1wErrHas(t, "perTransactionCap "+name, p7xBuild(t, map[string]any{"perTransactionCap": x}), capMsg)
	}
	if err := p7xBuild(t, map[string]any{"perTransactionCap": jsNumber(1), "autoApproveThreshold": jsNumber(0), "cumulativeCap": jsNumber(5)}); err != nil {
		t.Errorf("a cap of exactly 1 is valid: %v", err)
	}

	const periodMsg = "periodMs must be a finite number > 0 when given"
	for name, p := range map[string]any{"zero": jsNumber(0), "negative": jsNumber(-5), "infinite": math.Inf(1)} {
		n1wErrHas(t, "periodMs "+name, p7xBuild(t, map[string]any{"periodMs": p}), periodMsg)
	}

	const maxMsg = "maxTransactionsPerPeriod must be a positive integer when given"
	for name, m := range map[string]any{"zero": jsNumber(0), "negative": jsNumber(-1), "fraction": jsNumber(1.5), "infinite": math.Inf(1)} {
		n1wErrHas(t, "maxTransactionsPerPeriod "+name, p7xBuild(t, map[string]any{"maxTransactionsPerPeriod": m}), maxMsg)
	}
	if err := p7xBuild(t, map[string]any{"maxTransactionsPerPeriod": jsNumber(1)}); err != nil {
		t.Errorf("one transaction per period is valid: %v", err)
	}
}

func TestP7xPayGTComparesStringsByCodeUnits(t *testing.T) {
	if !payGT("b", "a") || payGT("a", "b") || payGT("a", "a") {
		t.Error("two strings compare as strings")
	}
	if payGT("10", "9") {
		t.Error(`"10" sorts before "9" as a string, even though 10 > 9 numerically`)
	}
	if !payGT(jsNumber(10), jsNumber(9)) || payGT(jsNumber(9), jsNumber(10)) {
		t.Error("two numbers compare numerically")
	}
	if !payGT("10", jsNumber(9)) {
		t.Error("a string against a number compares numerically")
	}
}

func TestP7xPayLengthOfNothingAndNzOfSmallNumbers(t *testing.T) {
	if n, err := payLength(nil); err == nil || n != 0 {
		t.Errorf("%v %v", n, err)
	}
	if got := payNz(jsNumber(1)); got != 1 {
		t.Errorf("payNz(1) = %v", got)
	}
	if got := payNz(jsNumber(0.5)); got != 0.5 {
		t.Errorf("payNz(0.5) = %v", got)
	}
}
