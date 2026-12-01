package pca

import (
	"strings"
	"testing"
)

// Each required component, missing on its own, is a configuration denial that names exactly that component.
func TestM3xAuthorizeExecutionOneMissingComponentDenies(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(o *AuthorizeExecutionOptions)
	}{
		{"audience", func(o *AuthorizeExecutionOptions) { o.Audience = "" }},
		{"grant or resolveGrant", func(o *AuthorizeExecutionOptions) { o.Grant = nil }},
		{"state", func(o *AuthorizeExecutionOptions) { o.State = nil }},
		{"isRevoked", func(o *AuthorizeExecutionOptions) { o.IsRevoked = nil }},
	} {
		p, _, op, opts := l14Exec(t, nil)
		c.edit(&opts)
		d := AuthorizeExecution(p, op, opts)
		want := "full policy mode is missing " + c.name + " (fail closed)"
		if d.Allow || d.Kind != ExecutionDenyConfig || d.Status != 403 || d.Reason != want {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}

// Among failing checks outside the core order, the one the verifier reported first decides.
func TestM3xExecutionDecisiveReasonFollowsReportOrder(t *testing.T) {
	r := AuthorizeResult{Checks: map[string]string{"zeta": "fail", "alpha": "fail"}, Reasons: []string{"zeta: first", "alpha: second"}}
	if got := executionDecisiveReason(r); got != "zeta: first" {
		t.Fatalf("got %q", got)
	}
	if !strings.HasPrefix(executionDecisiveReason(AuthorizeResult{}), "denied") {
		t.Fatal("no reasons is plain denied")
	}
}
