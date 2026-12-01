package pca

import "testing"

func TestM2xApprovalEscapeControlLineAndParagraphSeparators(t *testing.T) {
	if got := approvalEscapeControl("a b c"); got != "a\\u{2028}b\\u{2029}c" {
		t.Fatalf("%q", got)
	}
}

func TestM2xApprovalLineageLinesSurfacesARenderError(t *testing.T) {
	req := map[string]any{
		"id": "s1", "lineage": map[string]any{"because": "you asked"},
		"render": map[string]any{}, "renderDigest": "not-a-digest",
	}
	if _, err := ApprovalLineageLines(req); err == nil {
		t.Fatal("a malformed render digest must fail the lineage lines")
	}
}
