package pca

import (
	"strings"
	"testing"
)

func TestApprovalKillSummaryWithoutRisk(t *testing.T) {
	got := ApprovalActionSummary(map[string]any{"verb": "refund", "resource": "orders/1", "tier": "2"})
	if got != "refund on orders/1 (tier 2, risk NaN)" {
		t.Fatalf("summary: %q", got)
	}
}

func TestApprovalKillRenderDigestErrorSurfaces(t *testing.T) {
	req := map[string]any{
		"id": "s1", "lineage": map[string]any{"because": "you asked"},
		"render": map[string]any{}, "renderDigest": "not-a-digest",
	}
	if _, err := ApprovalRenderLines(req); err == nil {
		t.Fatal("a malformed render digest is an error")
	}
}

func TestApprovalKillEncodeURIComponent(t *testing.T) {
	if got := approvalEncodeURIComponent("AZaz09-_.!~*'()"); got != "AZaz09-_.!~*'()" {
		t.Fatalf("unreserved set: %q", got)
	}
	if got := approvalEncodeURIComponent(" @[`{/:é"); got != "%20%40%5B%60%7B%2F%3A%C3%A9" {
		t.Fatalf("reserved set: %q", got)
	}
}

func TestApprovalKillAppendQuery(t *testing.T) {
	if got := approvalAppendQuery("#frag", "k", "v"); got != "?k=v#frag" {
		t.Fatalf("fragment at index 0: %q", got)
	}
	if got := approvalAppendQuery("http://x/y?a=1#tok", "k", "v w"); got != "http://x/y?a=1&k=v%20w#tok" {
		t.Fatalf("query + fragment: %q", got)
	}
}

func TestApprovalKillKindsAndTransports(t *testing.T) {
	s := SlackApprovalChannel("http://example.invalid/hook", nil)
	if s.Kind() != "slack" || s.(*approvalSlack).transport == nil {
		t.Fatal("slack channel defaults its transport")
	}
	w := WebhookApprovalChannel("http://example.invalid/hook", nil, nil)
	if w.Kind() != "webhook" || w.(*approvalWebhook).transport == nil {
		t.Fatal("webhook channel defaults its transport")
	}
}

func TestApprovalKillUnformattableRequestIsAnError(t *testing.T) {
	bad := map[string]any{"id": "s1"} // no lineage
	ctx := &NotifyContext{}
	if _, err := BuildSlackMessage(bad, ctx); err == nil {
		t.Fatal("BuildSlackMessage")
	}
	if _, err := BuildWebhookBody(bad, ctx); err == nil {
		t.Fatal("BuildWebhookBody")
	}
	if _, err := BuildTextBody(bad, ctx); err == nil {
		t.Fatal("BuildTextBody")
	}
	sent := func(string, string) (string, error) { return "", nil }
	fetch := func(string, map[string]string, string) (ApprovalResponse, error) { return ApprovalResponse{OK: true, Status: 200}, nil }
	text, err := TextApprovalChannel("email", sent)
	if err != nil {
		t.Fatal(err)
	}
	channels := []ApprovalChannel{SlackApprovalChannel("http://example.invalid/hook", fetch), WebhookApprovalChannel("http://example.invalid/hook", fetch, nil), text}
	for _, c := range channels {
		if _, err := c.Notify(bad, ctx); err == nil {
			t.Fatalf("%s Notify must return the format error", c.Kind())
		}
		if _, err := CreateApprovalDispatcher([]ApprovalChannel{c}).NotifyAll(bad, ctx); err == nil {
			t.Fatalf("%s NotifyAll must return the format error", c.Kind())
		}
	}
}

func TestApprovalKillTextChannelKind(t *testing.T) {
	c, err := TextApprovalChannel("fax", nil)
	if c != nil || err == nil || !strings.Contains(err.Error(), "kind must be email, sms or push") {
		t.Fatalf("fax: %v %v", c, err)
	}
	for _, k := range []string{"email", "sms", "push"} {
		if c, err := TextApprovalChannel(k, nil); err != nil || c.Kind() != k {
			t.Fatalf("%s: %v", k, err)
		}
	}
}
