package pca

import (
	"math"
	"strings"
	"testing"
)

func p7xHasProblem(ps []string, want string) bool {
	for _, p := range ps {
		if p == want {
			return true
		}
	}
	return false
}

func TestP7xAp2BudgetMaxProblem(t *testing.T) {
	const want = "constraints[0].max: must be a non-negative number (major units)"
	probs := func(max any) []string {
		c := map[string]any{"type": "payment.budget", "currency": "USD"}
		if max != nil {
			c["max"] = max
		}
		return Ap2OpenPaymentMandateProblems(map[string]any{"constraints": []any{c}})
	}
	for _, bad := range []any{nil, -1.0, "x", math.Inf(1), math.NaN()} {
		if !p7xHasProblem(probs(bad), want) {
			t.Errorf("max %v must be flagged", bad)
		}
	}
	for _, ok := range []any{0.0, 5.5} {
		if p7xHasProblem(probs(ok), want) {
			t.Errorf("max %v must be accepted", ok)
		}
	}
}

func TestP7xAp2ToMinorUnitsNegativeZeroIsZero(t *testing.T) {
	v, err := Ap2ToMinorUnits(math.Copysign(0, -1), "USD")
	if err != nil || v != 0 || math.Signbit(v) {
		t.Fatalf("%v %v", v, err)
	}
}

func TestP7xAp2ToMinorUnitsErrorsReturnZero(t *testing.T) {
	if v, err := Ap2ToMinorUnits(1e300, "USD"); err == nil || v != 0 || !strings.Contains(err.Error(), "outside the safe integer range") {
		t.Fatalf("out of range: %v %v", v, err)
	}
	if v, err := Ap2ToMinorUnits(1.0, "usd"); err == nil || v != 0 {
		t.Fatalf("bad currency: %v %v", v, err)
	}
	if v, err := Ap2ToMinorUnits(-1.0, "USD"); err == nil || v != 0 {
		t.Fatalf("negative: %v %v", v, err)
	}
	if v, err := Ap2CurrencyExponent("usd"); err == nil || v != 0 {
		t.Fatalf("exponent of a bad currency: %v %v", v, err)
	}
}

func TestP7xAp2CheckoutMandateFlagsABadPcaClaim(t *testing.T) {
	ps := Ap2CheckoutMandateProblems(map[string]any{Ap2PcaClaim: "not an object"})
	if !p7xHasProblem(ps, Ap2PcaClaim+": must be an object") {
		t.Fatalf("%v", ps)
	}
}
