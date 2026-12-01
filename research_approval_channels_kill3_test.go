package pca

import "testing"

// A dangling key with no value is ignored, not read past the end.
func TestP5xApprovalAppendQueryIgnoresDanglingKey(t *testing.T) {
	if got := approvalAppendQuery("http://x/y", "k", "v", "dangling"); got != "http://x/y?k=v" {
		t.Fatalf("got %q", got)
	}
}
