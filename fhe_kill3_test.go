package pca

import (
	"bytes"
	"math"
	"testing"
)

func TestP5xFheParameters(t *testing.T) {
	degree, bits := FhePolyModulusDegree, FhePlainModulusBits
	if degree != 8192 || bits != 30 {
		t.Fatalf("degree %d bits %d", degree, bits)
	}
}

func TestP5xFhePlaintextVerdictRefusals(t *testing.T) {
	inputs := map[string]any{"semanticDistance": 0.5, "reversibility": 0.5, "blastRadius": 0.5, "taint": 0.5, "confidence": 0.5, "age": 0.5}
	core := fheKillCore(1, 1)
	if _, err := FhePlaintextVerdict(inputs, nil, 1.0); err == nil || err.Error() != "cannot read a member of null or undefined" {
		t.Fatalf("nil core: %v", err)
	}
	if _, err := FhePlaintextVerdict(inputs, map[string]any{"weights": nil, "kappa": 1.0}, 1.0); err == nil {
		t.Fatal("null weights must be refused")
	}
	if _, err := FhePlaintextVerdict(nil, core, 1.0); err == nil {
		t.Fatal("null inputs must be refused")
	}
}

func TestP5xFhePlaintextVerdictInfiniteKappaCostsNothing(t *testing.T) {
	inputs := map[string]any{"semanticDistance": 0.5, "reversibility": 0.5, "blastRadius": 0.5, "taint": 0.5, "confidence": 0.5, "age": 0.5}
	v, err := FhePlaintextVerdict(inputs, fheKillCore(1, math.Inf(1)), 1.0)
	if err != nil || v["admit"] != true {
		t.Fatalf("a non-finite kappa counts as 0: %v %v", v, err)
	}
}

func p5xFheSigned(t *testing.T) (map[string]any, []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, 32)
	nonce := bytes.Repeat([]byte{3}, 16)
	claim := map[string]any{"binding": map[string]any{"a": "1"}, "policy": map[string]any{"b": "2"}, "encInputs": "x"}
	signed, err := FheSignRiskClaim(claim, seed, "ctx", nonce)
	if err != nil {
		t.Fatal(err)
	}
	return signed, seed
}

func TestP5xFheSignRefusesAnUnhashablePolicy(t *testing.T) {
	claim := map[string]any{"binding": map[string]any{}, "policy": math.NaN(), "encInputs": "x"}
	out, err := FheSignRiskClaim(claim, bytes.Repeat([]byte{7}, 32), "ctx", bytes.Repeat([]byte{3}, 16))
	if err == nil || out != nil {
		t.Fatalf("%v %v", out, err)
	}
}

func TestP5xFheVerifyRefusesAClaimThatCannotBeHashed(t *testing.T) {
	signed, _ := p5xFheSigned(t)
	exp := func() FheClaimExpectations {
		return FheClaimExpectations{TrustedSigners: []string{signed["signer"].(string)}, Context: "ctx", Binding: map[string]any{"a": "1"},
			Policy: map[string]any{"b": "2"}, Nonces: FheMemoryNonceGuard(10)}
	}
	if r := FheVerifySignedRiskClaim(signed, exp()); r["ok"] != true {
		t.Fatalf("setup: %v", r)
	}
	signed["extra"] = math.NaN()
	r := FheVerifySignedRiskClaim(signed, exp())
	if r["ok"] != false || r["reason"] != "claim could not be verified (malformed)" {
		t.Fatalf("got %v", r)
	}
}

func TestP5xFheAttestRefusesAnUnhashableClaim(t *testing.T) {
	out, err := FheAttestVerdict(bytes.Repeat([]byte{7}, 32), map[string]any{"x": math.NaN()}, map[string]any{}, true)
	if err == nil || out != nil {
		t.Fatalf("%v %v", out, err)
	}
}

func TestP5xFheVerifyAttestationNonObjectIsMalformed(t *testing.T) {
	r := FheVerifyVerdictAttestation("nope", nil, "", nil)
	if r["ok"] != false || r["reason"] != "malformed attestation" {
		t.Fatalf("got %v", r)
	}
}
