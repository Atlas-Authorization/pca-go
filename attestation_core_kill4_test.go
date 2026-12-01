package pca

import (
	"strings"
	"testing"
)

// With an empty capability chain the grant's holder is the leaf; indexing an empty chain would fail the whole verification.
func TestM3xInsecureNonceEmptyChainFallsBackToTheGrant(t *testing.T) {
	ctx := kill2InsecureCtx()
	pc := ctx["pcactn"].(map[string]any)
	pc["cap_chain"] = []any{}
	pc["attestation"].(map[string]any)["epoch"] = float64(1)
	v := CreateAttestationVerifier(AttestationVerifierOpts{InsecureSelfDeclaredNonce: true,
		ResolveDocument: func(map[string]any) map[string]any { return map[string]any{"nonce": "x"} }})
	r := v.Verify(ctx)
	if r.OK || !strings.Contains(r.Reason, "does not match the server-issued nonce") {
		t.Fatalf("%+v", r)
	}
}

// The merged identity is hardware-measured for its weights whenever a root measured the chosen digest, even without a model id.
func TestM3xMultiRootWeightsMeasuredWithoutModelID(t *testing.T) {
	m, err := CreateMultiRootVerifier([]MultiRootAttestationRoot{
		kill2Root("a", false, kill2Pass(map[string]any{"weights_digest": "w", "weights_measured": true}))}, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := m.VerifyHardware(nil, nil, 0, ExpectedAttestationBinding{})
	if !r.OK || r.Measured["weights_digest"] != "w" || r.Measured["weights_measured"] != true {
		t.Fatalf("%+v", r)
	}
}
