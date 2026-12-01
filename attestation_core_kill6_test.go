package pca

import (
	"strings"
	"testing"
)

// A signed document whose validity window members are not numbers has a malformed window, whichever member it is.
func TestP7xAttestationNonNumericWindowMemberIsMalformed(t *testing.T) {
	att, doc, exp, ctx := attTestSetup(t)
	for _, member := range []string{"issued_at", "expires_at"} {
		body := map[string]any{}
		for k, v := range doc {
			if k != "sig" && k != "pq_sig" {
				body[k] = v
			}
		}
		body[member] = "soon"
		signed, err := att.signBody(body)
		if err != nil {
			t.Fatal(err)
		}
		v := VerifyAttestation(VerifyAttestationInput{Document: signed, Ctx: ctx, Expected: exp, NowMs: 1500, TrustedAttestorKeys: []string{att.PublicKey}})
		if v.OK || !strings.Contains(v.Reason, "malformed attestation validity window") {
			t.Errorf("%s: %+v", member, v)
		}
	}
}

// A nil verifier is a fault of the verifier itself: it is reported as a failed attestation, not a crash.
func TestP7xMultiRootNilVerifierFailsClosed(t *testing.T) {
	var m *MultiRootVerifier
	r := m.VerifyHardware(nil, nil, 0, ExpectedAttestationBinding{})
	if r.OK || !strings.HasPrefix(r.Reason, "multi-root attestation error (fail closed): ") {
		t.Fatalf("%+v", r)
	}
}

// Without a weights digest nothing was measured, even when a root says it measured the weights.
func TestP7xMultiRootNoWeightsDigestIsNotMeasured(t *testing.T) {
	m, err := CreateMultiRootVerifier([]MultiRootAttestationRoot{
		kill2Root("a", false, kill2Pass(map[string]any{"model_id": "m", "weights_measured": true}))}, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := m.VerifyHardware(nil, nil, 0, ExpectedAttestationBinding{})
	if !r.OK || r.Measured["weights_measured"] != false {
		t.Fatalf("%+v", r)
	}
}
