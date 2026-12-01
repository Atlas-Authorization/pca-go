package pca

import (
	"strings"
	"testing"
)

func ixRtKillObs(values map[string]any) map[string]any {
	return map[string]any{
		"map_digest": strings.Repeat("A", 43), "verb": "pay", "values": values,
		"y": 1.0, "source": "runtime", "observed_at": 5.0,
	}
}

func ixRtKillSeed() string { return b64.EncodeToString(fill(32, 7)) }

func ixRtKillSigned(t *testing.T) map[string]any {
	t.Helper()
	s, err := IntentSignObservation(ixRtKillObs(map[string]any{"amount": 3.0}), ixRtKillSeed())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ixRtKillWith(m map[string]any, k string, v any) map[string]any {
	c := map[string]any{}
	for kk, vv := range m {
		c[kk] = vv
	}
	c[k] = v
	return c
}

func TestIntentObservationKillSignAndVerify(t *testing.T) {
	s := ixRtKillSigned(t)
	if r := IntentVerifyObservation(s, map[string]any{}); r["ok"] != true {
		t.Fatalf("a freshly signed observation verifies: %v", r)
	}
	bad := IntentVerifyObservation(ixRtKillWith(s, "signer", "short"), map[string]any{})
	if bad["ok"] != false || bad["reason"] != "signer is not canonical base64url (32 bytes)" {
		t.Fatalf("a malformed signer is refused by shape: %v", bad)
	}
}

func TestIntentObservationKillSignRefusals(t *testing.T) {
	_, err := IntentSignObservation(ixRtKillObs(map[string]any{}), "short")
	if err == nil || !strings.Contains(err.Error(), "secret key must be a 32-byte seed") {
		t.Fatalf("a short seed is named: %v", err)
	}
	_, err = IntentSignObservation(ixRtKillObs(map[string]any{"a": 1e300}), ixRtKillSeed())
	if err == nil || !strings.Contains(err.Error(), "observation is not canonicalizable") {
		t.Fatalf("an unsafe number cannot be signed: %v", err)
	}
}

func TestIntentObservationKillVerifyCanonAndSuiteFailures(t *testing.T) {
	s := ixRtKillSigned(t)
	r := IntentVerifyObservation(ixRtKillWith(s, "values", map[string]any{"a": 1e300}), map[string]any{})
	if r["ok"] != false || r["reason"] != "malformed intent observation: the observation is not canonicalizable" {
		t.Fatalf("an uncanonicalizable body is malformed, not a bad signature: %v", r)
	}
	h := IntentVerifyObservation(ixRtKillWith(s, "alg", FrostHybridGroupAlg), map[string]any{})
	if h["ok"] != false || h["reason"] != "malformed intent observation: canonicalize: unsupported type undefined" {
		t.Fatalf("a hybrid suite without pq_pk is malformed: %v", h)
	}
}

func TestIntentTrustRampKillConstructorAndRecordErrors(t *testing.T) {
	r, err := NewIntentTrustRamp(nil, map[string]any{"rho0": 0.5, "rho1": 0.1})
	if err == nil || r != nil {
		t.Fatalf("an inverted drift band is refused: %v %v", r, err)
	}
	ramp, err := NewIntentTrustRamp(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := ixRtKillSigned(t)
	ctx := map[string]any{"mapDigest": strings.Repeat("A", 43), "trustedSigners": []any{s["signer"]}}
	if res, err := ramp.RecordObservation(s, ctx); err == nil {
		t.Fatalf("a ramp with no learner cannot record: %v", res)
	}
}
