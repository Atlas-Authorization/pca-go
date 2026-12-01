package pca

import (
	"bytes"
	"math"
	"testing"
)

func hkOpts(plan []map[string]any, b float64) HarnessOptions {
	return HarnessOptions{Grant: map[string]any{"id": "g"}, AgentSeed: bytes.Repeat([]byte{1}, 32), Plan: plan, Audience: "aud",
		Budget: map[string]any{"B": b, "tau": 0.0, "asOf": 0.0}}
}

func hkNode(id string) map[string]any {
	return map[string]any{"id": id, "verb": "pay", "resource": "r"}
}

func hkStep(h *Harness, id string) map[string]any {
	return h.Step(func() (any, error) { return map[string]any{"nodeId": id, "verb": "pay", "resource": "r"}, nil })
}

func TestHarnessMeasurementRefusals(t *testing.T) {
	if _, err := ComputeHarnessMeasurement("1", []any{}, "nope"); err == nil || err.Error() != "computeHarnessMeasurement: policy is not an object" {
		t.Errorf("non-object policy: %v", err)
	}
	pol := map[string]any{"weights": map[string]any{}, "theta1": 1.0, "theta2": 1.0, "kappa": 1.0}
	got, err := ComputeHarnessMeasurement(math.NaN(), []any{}, pol)
	if got != "" || err == nil {
		t.Errorf("unserializable version: %q %v", got, err)
	}
}

func TestHarnessAttestationVerifierConfig(t *testing.T) {
	if v, err := CreateHarnessAttestationVerifier(nil); v != nil || err == nil || err.Error() != "Cannot read properties of null" {
		t.Errorf("nil config: verifier %t, %v", v != nil, err)
	}
	// entries that are not non-empty strings never enter the allowlist
	v, err := CreateHarnessAttestationVerifier(map[string]any{"measurements": []any{1.0, ""}})
	if err != nil {
		t.Fatal(err)
	}
	out := v(map[string]any{})
	if out["reason"] != "harness attestation configured with an empty measurement allowlist (fail closed)" {
		t.Errorf("allowlist: %v", out)
	}
}

func TestNewHarnessRefusesDuplicatePlanIds(t *testing.T) {
	o := hkOpts([]map[string]any{{"id": "a"}, {"id": "a"}}, 1)
	if _, err := NewHarness(o); err == nil || err.Error() != "Harness: plan node ids must be unique" {
		t.Errorf("got %v", err)
	}
}

func TestNewHarnessDefaultsTheClockAndNonce(t *testing.T) {
	h, err := NewHarness(hkOpts([]map[string]any{hkNode("n")}, 1))
	if err != nil {
		t.Fatal(err)
	}
	if h.o.Now == nil || h.o.Now() <= 0 {
		t.Error("no default clock")
	}
	if len(h.o.Nonce()) != 32 || len(harnessNonce()) != 32 {
		t.Error("nonce is not 16 bytes of hex")
	}
}

func TestHarnessStepBudget(t *testing.T) {
	now := func() float64 { return 1000 }
	o := hkOpts([]map[string]any{hkNode("n")}, 0)
	o.Now = now
	h, err := NewHarness(o)
	if err != nil {
		t.Fatal(err)
	}
	out := hkStep(h, "n")
	if out["ok"] != false || out["reason"] != "over_budget" || out["requiredT"] != 3 {
		t.Errorf("empty budget: %v", out)
	}
	o = hkOpts([]map[string]any{hkNode("n")}, 1000)
	o.Now = now
	h, err = NewHarness(o)
	if err != nil {
		t.Fatal(err)
	}
	if out := hkStep(h, "n"); out["ok"] != true {
		t.Errorf("funded budget: %v", out)
	}
}

func TestHarnessStepNamesTheBuildFailureOnce(t *testing.T) {
	node := hkNode("BuildPCActn:x")
	node["params_digest"] = "bogus"
	o := hkOpts([]map[string]any{node}, 1000)
	o.Now = func() float64 { return 1000 }
	h, err := NewHarness(o)
	if err != nil {
		t.Fatal(err)
	}
	out := hkStep(h, "BuildPCActn:x")
	want := "could not build PCActn: buildPCActn: params do not match plan node BuildPCActn:x's params_digest"
	if out["reason"] != "bad_candidate" || out["detail"] != want {
		t.Errorf("got %v", out)
	}
}
