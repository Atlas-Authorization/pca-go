package pca

import "testing"

func m3xRefundAgent(t *testing.T) *FacadeAgent {
	t.Helper()
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Holder: mustKey(t), Goal: "g", Permissions: map[string][]string{"stripe": {"refund"}}, Aud: "rs", Now: 1_000_000})
	if err != nil {
		t.Fatal(err)
	}
	return ag
}

// A renderer that panics denies, naming the panic, instead of crashing the review.
func TestM3xReviewActionRendererPanicDenies(t *testing.T) {
	now := int64(2_000_000)
	o := ReviewOptions{Now: &now, Renderer: func(string, string, map[string]any) (map[string]any, error) { panic("boom") }}
	r := ReviewAction(m3xRefundAgent(t), "stripe.refund", "charge:ch_1", nil, o)
	if r.Kind != "deny" || r.Reason != "approval render failed (fail closed): boom" {
		t.Fatalf("%+v", r)
	}
}

// Without a review time the wall clock is used; a missing Now is never dereferenced.
func TestM3xReviewActionWithoutNowUsesTheClock(t *testing.T) {
	r := ReviewAction(m3xRefundAgent(t), "stripe.refund", "charge:ch_1", nil, ReviewOptions{InsecureUnboundApproval: true})
	if r.Kind == "" {
		t.Fatalf("%+v", r)
	}
}

// A class approval whose identity cannot be hashed is an error.
func TestM3xApproveClassUnhashableByIsAnError(t *testing.T) {
	now := int64(1000)
	if c, err := ApproveClass([]string{"stripe.refund"}, ApproveClassOptions{Now: &now, TTLMs: 1000, By: "\xed\xa0\x80"}); err == nil || c.ID != "" {
		t.Fatalf("%+v %v", c, err)
	}
}
