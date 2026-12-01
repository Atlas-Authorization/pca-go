package pca

import "testing"

// approvals.go ReviewAction: a step-up whose request cannot be hashed (a lone surrogate in the resource) fails closed as a deny.
func TestN1yReviewActionUnhashableRequestDenies(t *testing.T) {
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Holder: mustKey(t), Goal: "g", Permissions: map[string][]string{"stripe": {"refund"}}, Aud: "rs", Now: 1_000_000})
	if err != nil {
		t.Fatal(err)
	}
	now := int64(2_000_000)
	o := ReviewOptions{Now: &now, InsecureUnboundApproval: true}
	if r := ReviewAction(ag, "stripe.refund", "charge:ch_1", nil, o); r.Kind != "step_up" || r.Request == nil || r.Request.ID == "" {
		t.Fatalf("a refund needs a step-up: %+v", r)
	}
	r := ReviewAction(ag, "stripe.refund", "charge:\xed\xa0\x80", nil, o)
	if r.Kind != "deny" || r.Request != nil || r.Reason != "approval request failed (fail closed): canonicalize: lone surrogate in string" {
		t.Fatalf("%+v", r)
	}
}
