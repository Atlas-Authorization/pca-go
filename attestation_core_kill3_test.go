package pca

import (
	"strings"
	"testing"
)

func n2zAttIn(t *testing.T) VerifyAttestationInput {
	t.Helper()
	att, doc, exp, ctx := attTestSetup(t)
	return VerifyAttestationInput{Document: doc, Ctx: ctx, Expected: exp, NowMs: 1500, TrustedAttestorKeys: []string{att.PublicKey}}
}

// A declared clock skew of zero (or a negative one) is no tolerance at all: the window edges are exact.
func TestN2zAttestationZeroSkewIsExact(t *testing.T) {
	for _, skew := range []float64{0, -5} {
		in := n2zAttIn(t)
		in.ClockSkewMs = &skew
		in.NowMs = 999
		if v := VerifyAttestation(in); v.OK || !strings.Contains(v.Reason, "attestation not yet valid") {
			t.Fatalf("skew %v before the window: %+v", skew, v)
		}
		in.NowMs = 2001
		if v := VerifyAttestation(in); v.OK || !strings.Contains(v.Reason, "attestation expired") {
			t.Fatalf("skew %v after the window: %+v", skew, v)
		}
		in.NowMs = 1000
		if v := VerifyAttestation(in); !v.OK {
			t.Fatalf("skew %v at the window start: %+v", skew, v)
		}
	}
}

// A zero nonce-age bound is ignored (the default applies); a positive one is enforced.
func TestN2zAttestationNonceAgeBoundMustBePositive(t *testing.T) {
	issued := 1400.0
	zero, tight := 0.0, 50.0
	in := n2zAttIn(t)
	in.Expected.NonceIssuedAt = &issued
	in.MaxNonceAgeMs = &zero
	if v := VerifyAttestation(in); !v.OK {
		t.Fatalf("a zero bound falls back to the default: %+v", v)
	}
	in.MaxNonceAgeMs = &tight
	if v := VerifyAttestation(in); v.OK || !strings.Contains(v.Reason, "attestation nonce expired (stale quote)") {
		t.Fatalf("a 50 ms bound refuses a 100 ms old nonce: %+v", v)
	}
}

// A signed document whose binding member is the empty string is reported as unbound, not as a binding mismatch.
func TestN2zAttestationEmptyBindingIsUnbound(t *testing.T) {
	att, doc, exp, ctx := attTestSetup(t)
	body := map[string]any{}
	for k, v := range doc {
		if k != "sig" && k != "pq_sig" {
			body[k] = v
		}
	}
	body["binding"] = ""
	signed, err := att.signBody(body)
	if err != nil {
		t.Fatal(err)
	}
	v := VerifyAttestation(VerifyAttestationInput{Document: signed, Ctx: ctx, Expected: exp, NowMs: 1500, TrustedAttestorKeys: []string{att.PublicKey}})
	if v.OK || v.Reason != "attestation is not bound (binding absent)" {
		t.Fatalf("%+v", v)
	}
}

func TestN2zAttestationVerifierLabelForInsecureNonce(t *testing.T) {
	v := CreateAttestationVerifier(AttestationVerifierOpts{InsecureSelfDeclaredNonce: true})
	if got := v.Assurance(); got.Level != "unknown" || got.Vendor != "insecure-self-declared-nonce" {
		t.Fatalf("%+v", got)
	}
	if got := CreateAttestationVerifier(AttestationVerifierOpts{}).Assurance(); got.Level != "software" {
		t.Fatalf("%+v", got)
	}
}

func TestN2zMultiRootContainsAPanickingRoot(t *testing.T) {
	boom := MultiRootAttestationRoot{ID: "a", Required: true, Verifier: AttestationHardwareFunc(func(doc, ctx map[string]any, nowMs int64, e ExpectedAttestationBinding) HardwareResult {
		panic("boom")
	})}
	m, err := CreateMultiRootVerifier([]MultiRootAttestationRoot{boom}, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := m.VerifyHardware(nil, nil, 0, ExpectedAttestationBinding{})
	if r.OK || r.Reason != "required attestation root 'a' failed: root 'a' threw (fail closed): boom" {
		t.Fatalf("%+v", r)
	}
}

// Without a guardian seed no tree head is signed, even by a caller-supplied signer.
func TestN2zAnchorWithoutSeedNeverCallsTheSigner(t *testing.T) {
	called := false
	o := AttestationAnchorOptions{Ledger: kill2Ledger{}, SignTreeHead: func(seed []byte, head map[string]any, s *SuiteOpts) (map[string]any, error) {
		called = true
		return map[string]any{"ok": true}, nil
	}}
	a, err := AnchorAttestationEvidence(VerifiedAttestationEvidence{Binding: ExpectedAttestationBinding{Epoch: 1}}, o)
	if err != nil || a.Sth != nil || called {
		t.Fatalf("%+v %v called=%v", a, err, called)
	}
}
