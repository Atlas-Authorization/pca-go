package pca

import (
	"errors"
	"testing"
)

func TestN3xJwsSegmentsRejectBadSignatureSegment(t *testing.T) {
	// "e30" is canonical base64url for "{}": the protected segment is fine, the signature segment is not.
	_, err := AssertCanonicalJwsSegments("e30", "!!!", 0)
	var ce *CanonicalJwsError
	if !errors.As(err, &ce) {
		t.Fatalf("a non-canonical signature segment must be refused, got %v", err)
	}
	if _, err := AssertCanonicalJwsSegments("e30", "AAAA", 0); err != nil {
		t.Fatalf("a canonical signature segment is accepted: %v", err)
	}
}
