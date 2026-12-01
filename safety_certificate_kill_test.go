package pca

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func l6SafetyKey(t *testing.T) *KeyPair {
	t.Helper()
	k, err := KeyPairFromSeedB64u(b64.EncodeToString(fill(32, 9)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func l6SafetyPolicy() RiskPolicy {
	return RiskPolicy{Weights: RiskWeights{Alpha: 0.25, Beta: 0.2, Gamma: 0.2, Delta: 0.2, Epsilon: 0.1, Zeta: 0.05}, Theta1: 0.25, Theta2: 0.6, Kappa: 2, Lambda: 0.0005, Rho: 0.5, BMax: 5}
}

func TestL6SafetyHTTPSPlain(t *testing.T) {
	for _, ref := range []string{" https://example.com/x ", "\x01https://example.com/", "https://exa\tmple.com/", "https://example.com\n/x",
		"https://example.com:65535/", "https://example.com:443"} {
		if !safetyHTTPSPlain(ref) {
			t.Errorf("%q must be accepted", ref)
		}
	}
	for _, ref := range []string{"https://example.com:99999/", "https://example.com:65536/", "https://:443/", "https://user@example.com/",
		"https://u:p@example.com/", "http://example.com/", "https://", ""} {
		if safetyHTTPSPlain(ref) {
			t.Errorf("%q must be refused", ref)
		}
	}
}

func TestL6ValidateSafetyChecksTypedAndEvidenceLength(t *testing.T) {
	ok := SafetyCheck{ID: "a", Status: "passed", Evidence: SafetyCheckEvidence{Kind: "url", Ref: "https://example.com/r"}, At: 1}
	if got := ValidateSafetyChecks([]SafetyCheck{ok}); got != "" {
		t.Fatalf("typed checks: %q", got)
	}
	if got := ValidateSafetyChecks([]SafetyCheck{}); got != "" {
		t.Fatalf("no checks: %q", got)
	}
	const prefix = "https://example.com/"
	edge := ok
	edge.Evidence.Ref = prefix + strings.Repeat("a", 2048-len(prefix))
	if got := ValidateSafetyChecks([]SafetyCheck{edge}); got != "" {
		t.Fatalf("2048 units: %q", got)
	}
	edge.Evidence.Ref += "a"
	if got := ValidateSafetyChecks([]SafetyCheck{edge}); got != "check 'a' evidence URL must be a plain https URL" {
		t.Fatalf("2049 units: %q", got)
	}
}

func TestL6RiskPolicyWirePassesADecodedPolicyThrough(t *testing.T) {
	m := map[string]any{"bMax": jsNumber(5)}
	if got := riskPolicyWire(m); !reflect.DeepEqual(got, m) {
		t.Fatalf("got %v", got)
	}
	if got := riskPolicyWire("x"); got != "x" {
		t.Fatalf("got %v", got)
	}
}

func TestL6IssueSafetyCertificateFields(t *testing.T) {
	key := l6SafetyKey(t)
	at, inst, ref := 1700000000000.0, "inst-1", "grant-1"
	cert, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy(), GuardianSecret: key, IssuedAt: &at, Instance: &inst, GrantRef: &ref})
	if err != nil {
		t.Fatal(err)
	}
	if cert["issued_at"] != jsNumber(at) || cert["instance"] != "inst-1" {
		t.Fatalf("issued_at %v instance %v", cert["issued_at"], cert["instance"])
	}
	if _, has := cert["checks"]; has {
		t.Fatal("nil checks must be absent")
	}
	if v := VerifySafetyCertificate(cert, SafetyVerifyOptions{}); !v.OK {
		t.Fatalf("verdict %+v", v)
	}
	bare, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy(), GuardianSecret: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := bare["instance"]; has {
		t.Fatal("no instance must be absent")
	}
	if bare["issued_at"] == nil {
		t.Fatal("issued_at must default to now")
	}
	// a certificate issued now is inside a wide age window under the clock, with no Now given
	age := 3_600_000.0
	if v := VerifySafetyCertificate(bare, SafetyVerifyOptions{MaxAgeMs: &age}); !v.OK {
		t.Fatalf("fresh certificate: %+v", v)
	}
}

func TestL6IssueSafetyCertificateSignerFailureIsAnError(t *testing.T) {
	suite := &SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: g10agFakePq(pqMlDsa65, "pk", errors.New("signer down"))}
	if cert, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy(), GuardianSecret: l6SafetyKey(t), Suite: suite}); err == nil || cert != nil {
		t.Fatalf("cert %v err %v", cert, err)
	}
}

func TestL6VerifySafetyCertificateRefusesAnyBadStatedBound(t *testing.T) {
	const want = "stated bound does not equal B_max/κ recomputed from the parameters"
	for name, bound := range map[string]any{"string": "2.5", "nan": math.NaN(), "inf": math.Inf(1), "other": jsNumber(99), "nil": nil} {
		cert, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy(), GuardianSecret: l6SafetyKey(t)})
		if err != nil {
			t.Fatal(err)
		}
		cert["bound"] = bound
		if v := VerifySafetyCertificate(cert, SafetyVerifyOptions{}); v.OK || v.Reason != want || !v.HasBound || v.RecomputedBound != 2.5 {
			t.Fatalf("%s: %+v", name, v)
		}
	}
}
