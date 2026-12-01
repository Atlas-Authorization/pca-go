package pca

import "testing"

func TestM2xA2AAssertSegmentsReportsAProtectedDecodeError(t *testing.T) {
	err := a2acAssertSegments("A$", "AAAA")
	if err == nil || err.Error() != "non-canonical compact JWS: bad-character" {
		t.Fatalf("got %v", err)
	}
}
