package pca

import (
	"strings"
	"testing"
)

func TestP4xIssueSafetyCertificateGrantRefAndGuardianKey(t *testing.T) {
	key := l6SafetyKey(t)
	ref := "grant-9"
	cert, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy(), GuardianSecret: key, GrantRef: &ref})
	if err != nil || cert["grant_ref"] != "grant-9" {
		t.Fatalf("%v %v", cert["grant_ref"], err)
	}
	bare, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy(), GuardianSecret: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := bare["grant_ref"]; has {
		t.Fatal("no grant ref must be absent")
	}
	cert, err = IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy()})
	if err == nil || cert != nil || err.Error() != "issueSafetyCertificate: a guardian key is required" {
		t.Fatalf("%v %v", cert, err)
	}
}

func TestP4xIssueSafetyCertificateSuiteNeedsAPostQuantumKey(t *testing.T) {
	suite := &SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65"}
	cert, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy(), GuardianSecret: l6SafetyKey(t), Suite: suite})
	if err == nil || cert != nil || err.Error() != "issueSafetyCertificate: the suite needs a post-quantum key pair" {
		t.Fatalf("%v %v", cert, err)
	}
}

// With two checks of the same id (a guardian can sign such a certificate), the first one found decides a required check.
func TestP4xSafetyVerifyRequiredCheckUsesTheFirstMatch(t *testing.T) {
	key := l6SafetyKey(t)
	ev := SafetyCheckEvidence{Kind: "url", Ref: "https://example.com/r"}
	cert, err := IssueSafetyCertificate(SafetyCertificateIssue{Policy: l6SafetyPolicy(), GuardianSecret: key, Checks: []SafetyCheck{
		{ID: "a", Status: "passed", Evidence: ev, At: 1}, {ID: "b", Status: "failed", Evidence: ev, At: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	cert["checks"].([]any)[1].(map[string]any)["id"] = "a"
	delete(cert, "sig")
	msg, err := SafetyCertificateMessage(cert)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := SignSuiteArtifact(nil, key, msg)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range fields {
		cert[k] = v
	}
	if v := VerifySafetyCertificate(cert, SafetyVerifyOptions{}); !v.OK {
		t.Fatalf("precondition, re-signed certificate: %+v", v)
	}
	if v := VerifySafetyCertificate(cert, SafetyVerifyOptions{RequireChecks: []string{"a"}}); !v.OK {
		t.Fatalf("%+v", v)
	}
}

func TestP4xDecodeSafetyCertificateSizeBoundary(t *testing.T) {
	head := `{"v":1,"sig":"s","guardian":"g","params":{},"pad":"`
	tail := `"}`
	pad := strings.Repeat("a", MaxJSONBytes-len(head)-len(tail))
	at := head + pad + tail
	if len(at) != MaxJSONBytes {
		t.Fatalf("precondition: %d", len(at))
	}
	if DecodeSafetyCertificate(at) == nil {
		t.Fatal("exactly MaxJSONBytes must decode")
	}
	if DecodeSafetyCertificate(head+pad+"a"+tail) != nil {
		t.Fatal("one byte over must be refused")
	}
}
