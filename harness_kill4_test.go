package pca

import (
	"bytes"
	"math"
	"testing"
)

func TestP5xHarnessMeasurementRefusalReturnsEmpty(t *testing.T) {
	got, err := ComputeHarnessMeasurement("1", []any{}, "nope")
	if got != "" || err == nil {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestP5xHarnessFinRejectsEveryNonFinite(t *testing.T) {
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, ok := harnessFin(v); ok {
			t.Fatalf("%v is not finite", v)
		}
	}
	if f, ok := harnessFin(2.5); !ok || f != 2.5 {
		t.Fatalf("2.5: %v %v", f, ok)
	}
}

func TestP5xHarnessToFixedEdges(t *testing.T) {
	if got := harnessToFixed(3, 0); got != "3" {
		t.Fatalf("zero digits: %q", got)
	}
	if got := harnessToFixed(1.5, 1); got != "1.5" {
		t.Fatalf("one digit: %q", got)
	}
	if got := harnessToFixed(math.NaN(), 2); got != "NaN" {
		t.Fatalf("NaN: %q", got)
	}
	if got := harnessToFixed(math.Inf(-1), 2); got != jsNumberString(math.Inf(-1)) {
		t.Fatalf("-Inf: %q", got)
	}
	if got := harnessToFixed(1e21, 2); got != jsNumberString(1e21) {
		t.Fatalf("1e21 uses exponent form: %q", got)
	}
}

func TestP5xHarnessTrustBudgetAsOfMustBeNumeric(t *testing.T) {
	h := &Harness{budget: map[string]any{"B": 1.0, "tau": 2.0, "asOf": "x"}}
	if b := h.trustBudget(); b.HasAsOf || b.B != 1 || b.Tau != 2 {
		t.Fatalf("non-numeric asOf: %+v", b)
	}
	h = &Harness{budget: map[string]any{"B": 1.0, "tau": 2.0, "asOf": 7.0}}
	if b := h.trustBudget(); !b.HasAsOf || b.AsOf != 7 {
		t.Fatalf("numeric asOf: %+v", b)
	}
	h = &Harness{budget: map[string]any{"B": 1.0, "tau": 2.0, "asOf": nil}}
	if b := h.trustBudget(); b.HasAsOf {
		t.Fatalf("nil asOf: %+v", b)
	}
}

func TestP5xNewHarnessRefusals(t *testing.T) {
	o := hkOpts([]map[string]any{hkNode("n")}, 1)
	o.AgentSeed = bytes.Repeat([]byte{1}, 31)
	if _, err := NewHarness(o); err == nil || err.Error() != "Harness: `agentSecret` must be a 32-byte Ed25519 secret key" {
		t.Fatalf("short seed: %v", err)
	}
	o = hkOpts([]map[string]any{}, 1)
	if _, err := NewHarness(o); err == nil || err.Error() != "Harness: `plan` must be a non-empty array (an empty plan authorises nothing)" {
		t.Fatalf("empty plan: %v", err)
	}
}

func TestP5xHarnessStepRefusesWhenMeasurementCannotBeBuilt(t *testing.T) {
	pn, err := NormalizeJSON(DefaultRiskPolicy())
	if err != nil {
		t.Fatal(err)
	}
	pol := map[string]any{}
	for k, v := range pn.(map[string]any) {
		pol[k] = v
	}
	pol["kappa"] = math.NaN() // not serialisable, so the attested measurement cannot be built
	pol["theta1"] = -1.0
	pol["theta2"] = -1.0
	o := hkOpts([]map[string]any{hkNode("n")}, 1e6)
	o.Policy = pol
	o.Attestation = map[string]any{"operator": "op"}
	h, err := NewHarness(o)
	if err != nil {
		t.Fatal(err)
	}
	out := hkStep(h, "n")
	if out["ok"] != false || out["reason"] != "bad_candidate" {
		t.Fatalf("got %v", out)
	}
}
