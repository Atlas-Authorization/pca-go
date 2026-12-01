package pca

import "testing"

type authKillHook struct{ label *AssuranceLabel }

func (authKillHook) Verify(map[string]any) AttestationHookResult {
	return AttestationHookResult{Enforced: true, OK: true}
}

func (h authKillHook) Assurance() AssuranceLabel { return *h.label }

type authKillPlain struct{}

func (authKillPlain) Verify(map[string]any) AttestationHookResult {
	return AttestationHookResult{Enforced: true, OK: true}
}

// authorize.go assuranceReport: the attestation hook actually used (in.Attestation) labels the check when no AssuranceHooks
// value is given, and an explicit AssuranceHooks label is not overwritten by it.
func TestAuthorizeAssuranceHookFallback(t *testing.T) {
	hw := &AssuranceLabel{Level: "hardware", Vendor: "v"}
	req := &AssuranceRequirement{Attestation: "hardware"}

	in, _, p := g01Fix(t)
	in.Attestation = authKillHook{label: hw}
	in.RequireAssurance = req
	if r := Authorize(p, in); !r.Allow {
		t.Fatalf("labelled in.Attestation must meet the requirement: %+v", r)
	}
	in, _, p = g01Fix(t)
	in.Attestation = authKillPlain{}
	in.AssuranceHooks = AssuranceHooks{Attestation: authKillHook{label: hw}}
	in.RequireAssurance = req
	if r := Authorize(p, in); !r.Allow {
		t.Fatalf("an explicit AssuranceHooks label must not be replaced: %+v", r)
	}
}
