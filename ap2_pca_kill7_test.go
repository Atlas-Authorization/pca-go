package pca

import (
	"strings"
	"testing"
)

func TestP4xAp2ToJSONReportsTheStringifyError(t *testing.T) {
	f := func() {}
	_, want := ap2Stringify(f)
	if want == nil {
		t.Fatal("a function was stringified")
	}
	if v, err := ap2ToJSON(f); err == nil || v != nil || err.Error() != want.Error() {
		t.Errorf("%v %v, want %v", v, err, want)
	}
}

func TestP4xAp2OpenExpiryWithoutAPeriodEndOrExpIsZero(t *testing.T) {
	v, err := ap2OpenExpiry(map[string]any{}, Ap2FromTermsOptions{})
	if err == nil || v != 0 || !strings.Contains(err.Error(), "exp is required") {
		t.Fatalf("%v %v", v, err)
	}
}

func TestP4xAp2BindingRefusals(t *testing.T) {
	m := killFixClosedMandate(t)

	// a disclosure that is not ASCII cannot be digested
	in := killBindInput(m)
	in.Open = "e30.e30.AA~é~"
	if _, err := Ap2BuildPcaPaymentBinding(in); err == nil || !strings.Contains(err.Error(), "digest input must be ASCII") {
		t.Errorf("open digest: %v", err)
	}

	// the agent key must have a thumbprint
	in = killBindInput(m)
	in.AgentJwk = map[string]any{}
	_, want := Ap2JwkThumbprint(in.AgentJwk)
	if want == nil {
		t.Fatal("an empty JWK has a thumbprint")
	}
	if out, err := Ap2BuildPcaPaymentBinding(in); err == nil || out != nil || err.Error() != want.Error() {
		t.Errorf("thumbprint: %v %v, want %v", out, err, want)
	}
}
