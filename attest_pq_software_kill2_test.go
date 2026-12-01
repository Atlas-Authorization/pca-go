package pca

import (
	"errors"
	"math"
	"testing"
)

func n6xPqAttestor(t *testing.T) *PqSoftwareAttestor {
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", fill(32, 9))
	if err != nil {
		t.Fatal(err)
	}
	att, err := CreatePqSoftwareAttestor("ml-dsa-65", pq, nil)
	if err != nil {
		t.Fatal(err)
	}
	return att
}

// A claim that cannot be normalized (invalid UTF-8) is an error, never a half-built statement.
func TestN6xPqAttestRefusesInvalidUTF8Claim(t *testing.T) {
	st, err := n6xPqAttestor(t).Attest(PqAttestationClaims{Measurement: "aa", Operator: "\xff", HolderPub: "h", GrantRef: "g", Epoch: 3, Nonce: attTestNonce})
	if err == nil || st != nil {
		t.Fatalf("got %v %v", st, err)
	}
}

// A signing failure comes back as the error.
func TestN6xPqAttestSigningFailureIsReturned(t *testing.T) {
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", fill(32, 9))
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("sign down")
	bad := *pq
	bad.sign = func([]byte) ([]byte, error) { return nil, boom }
	att, err := CreatePqSoftwareAttestor("ml-dsa-65", &bad, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := att.Attest(PqAttestationClaims{Measurement: "aa", HolderPub: "h", GrantRef: "g", Epoch: 3, Nonce: attTestNonce})
	if err != boom || st != nil {
		t.Fatalf("got %v %v", st, err)
	}
}

// A statement whose body has no canonical form is refused, even when its signature covers only the domain prefix.
func TestN6xPqVerifyRefusesUncanonicalBody(t *testing.T) {
	att := n6xPqAttestor(t)
	exp := ExpectedAttestationBinding{HolderPub: "h", GrantRef: "g", Epoch: 3, Nonce: attTestNonce}
	st, err := att.Attest(PqAttestationClaims{Measurement: "aa", HolderPub: "h", GrantRef: "g", Epoch: 3, Nonce: attTestNonce})
	if err != nil {
		t.Fatal(err)
	}
	st["extra"] = math.NaN()
	sig, pqSig, err := signWithSuite(att.suite, att.ed, []byte(PqAttestDomain))
	if err != nil {
		t.Fatal(err)
	}
	st["sig"] = sig
	delete(st, "pq_sig")
	if pqSig != "" {
		st["pq_sig"] = pqSig
	}
	v, err := CreatePqSoftwareVerifier(PqSoftwareVerifierOptions{
		TrustedPqPublicKeys: []string{att.PqPublicKey},
		Policy:              PqSoftwarePolicy{Measurements: []string{"aa"}},
		ResolveEvidence:     func(_, _ map[string]any) map[string]any { return st },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := v.VerifyHardware(nil, nil, 0, exp)
	if r.OK || r.Reason != "PQ attestation signature does not verify" {
		t.Fatalf("got %+v", r)
	}
}
