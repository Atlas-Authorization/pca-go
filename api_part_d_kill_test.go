package pca

import "testing"

// A malformed trust configuration is refused with its own reason before the head is looked at.
func TestN6xMeshCheckCosignedHeadReportsTrustReason(t *testing.T) {
	if got := MeshCheckCosignedHead(map[string]any{}, "d", "not a trust", nil); got != "invalid trust configuration" {
		t.Fatalf("got %q", got)
	}
}
