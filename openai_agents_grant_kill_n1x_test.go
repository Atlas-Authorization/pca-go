package pca

import (
	"strings"
	"testing"
)

// openai_agents_grant.go OAGrantVerifier: without a grant the refusal names why and reports no checks.
func TestN1xOAGrantVerifierNoGrantReason(t *testing.T) {
	v, err := OAGrantVerifier(OAGrantVerify{}, nil)(map[string]any{})
	if err != nil || v.Allow || v.Reason == nil || *v.Reason != "no verifier configured" || len(v.Checks) != 0 {
		t.Fatalf("%+v %v", v, err)
	}
}

// openai_agents_grant.go OAGrantVerifier: an allowing proof carries no reason; a refused one carries the failing check's reason.
func TestN1xOAGrantVerifierReason(t *testing.T) {
	g := killFixGrant(t)
	p := killFixPCActn(t, g, killAction{})
	gv := OAGrantVerify{Grant: g.Grant, Now: func() int64 { return killFixNow }, Options: VerifyOptions{InsecureSkipPlanRootCheck: true}}
	aud := killFixAud
	ok, err := OAGrantVerifier(gv, &aud)(p)
	if err != nil || !ok.Allow || ok.Reason != nil || len(ok.Checks) == 0 {
		t.Fatalf("allow: %+v %v", ok, err)
	}
	other := "another-audience"
	bad, err := OAGrantVerifier(gv, &other)(p)
	if err != nil || bad.Allow || bad.Reason == nil || !strings.HasPrefix(*bad.Reason, "audience: ") || bad.Checks["audience"] != false {
		t.Fatalf("refuse: %+v %v", bad, err)
	}
}
