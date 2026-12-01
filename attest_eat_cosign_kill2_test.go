package pca

import "testing"

// A verdict carries only the members the appraisal and claims actually have.
func TestP8xEatVerdictFromAppraisalOmitsAbsentTrustworthy(t *testing.T) {
	v := EatVerdictFromAppraisal(map[string]any{"tier": "hardware"}, map[string]any{})
	if _, has := v["trustworthy"]; has {
		t.Fatalf("trustworthy must be absent: %v", v)
	}
	if v["tier"] != "hardware" {
		t.Fatalf("tier: %v", v)
	}
}

// The measured runtime identity is the launch measurement when it is a non-empty string.
func TestP8xEatVerdictFromAppraisalUsesRuntimeMeasurement(t *testing.T) {
	claims := map[string]any{"measured": map[string]any{"runtime_measurement": "rm-1"}}
	v := EatVerdictFromAppraisal(map[string]any{"tier": "t"}, claims)
	if v["measurement"] != "rm-1" {
		t.Fatalf("measurement: %v", v["measurement"])
	}
}

// The co-sign time boundaries: a signature made exactly now is not from the future, and a one millisecond window is a valid one.
func TestP8xEatVerifyCoSignedAgeBoundaries(t *testing.T) {
	kp := n7xCosignKey(t)
	signed, err := EatCoSignAttestation(map[string]any{"tier": "t", "trustworthy": true}, EatCoSignOptions{Pq: kp, Now: 1000})
	if err != nil {
		t.Fatal(err)
	}
	r := EatVerifyCoSignedAttestation(signed, map[string]any{"now": float64(1000), "maxAgeMs": float64(1)})
	if r["ok"] != true {
		t.Fatalf("signed at the verifier's now with a 1 ms window: %v", r)
	}
	r = EatVerifyCoSignedAttestation(signed, map[string]any{"now": float64(1000), "maxAgeMs": float64(0.5)})
	if r["ok"] != true {
		t.Fatalf("half a millisecond is a positive window: %v", r)
	}
	r = EatVerifyCoSignedAttestation(signed, map[string]any{"now": float64(999), "maxAgeMs": float64(10)})
	if r["ok"] != false || r["reason"] != "co-sign timestamp is in the future" {
		t.Fatalf("future: %v", r)
	}
}
