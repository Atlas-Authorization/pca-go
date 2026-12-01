package pca

import (
	"math"
	"testing"
)

func TestN2xSafetyVerifyAgePolicyRefusesNonFiniteInputs(t *testing.T) {
	const want = "invalid age policy or issue time"
	key := l6SafetyKey(t)
	at := 1700000000000.0
	cert, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy(), GuardianSecret: key, IssuedAt: &at})
	if err != nil {
		t.Fatal(err)
	}
	fin, now := 1000.0, at+10
	nan, pinf, ninf := math.NaN(), math.Inf(1), math.Inf(-1)
	cases := map[string]SafetyVerifyOptions{
		"maxAge NaN":  {MaxAgeMs: &nan, Now: &now},
		"maxAge +Inf": {MaxAgeMs: &pinf, Now: &now},
		"maxAge -Inf": {MaxAgeMs: &ninf, Now: &now},
		"now NaN":     {MaxAgeMs: &fin, Now: &nan},
		"now +Inf":    {MaxAgeMs: &fin, Now: &pinf},
		"now -Inf":    {MaxAgeMs: &fin, Now: &ninf},
	}
	for name, o := range cases {
		if v := VerifySafetyCertificate(cert, o); v.OK || v.Reason != want {
			t.Errorf("%s: %+v", name, v)
		}
	}
	if v := VerifySafetyCertificate(cert, SafetyVerifyOptions{MaxAgeMs: &fin, Now: &now}); !v.OK {
		t.Errorf("finite policy: %+v", v)
	}
}

func TestN2xSafetyVerifyAgePolicyRefusesNonNumericIssuedAt(t *testing.T) {
	key := l6SafetyKey(t)
	cert, err := issueSafetyCertificateValue(riskPolicyWire(l6SafetyPolicy()), key, nil, nil, nil, false, "yesterday", nil)
	if err != nil {
		t.Fatal(err)
	}
	age, now := 1000.0, 1700000000000.0
	if v := VerifySafetyCertificate(cert, SafetyVerifyOptions{MaxAgeMs: &age, Now: &now}); v.OK || v.Reason != "invalid age policy or issue time" {
		t.Fatalf("%+v", v)
	}
}
