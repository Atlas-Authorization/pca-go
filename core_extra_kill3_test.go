package pca

import (
	"math"
	"strings"
	"testing"
)

// A leaf that has no canonical form is an error, not a proof over a partial tree.
func TestM3xMerkleProofRefusesAnUnhashableLeaf(t *testing.T) {
	p, err := MerkleProof([]any{"ok", math.NaN()}, 0)
	if err == nil || p != nil {
		t.Fatalf("got %v %v", p, err)
	}
}

// The artifact cap is inclusive: exactly MaxArtifactBytes passes, one more byte does not.
func TestM3xArtifactTooLargeBoundary(t *testing.T) {
	if ArtifactTooLarge(strings.Repeat("a", MaxArtifactBytes)) {
		t.Fatal("exactly the cap is within it")
	}
	if !ArtifactTooLarge(strings.Repeat("a", MaxArtifactBytes+1)) {
		t.Fatal("one byte over the cap is too large")
	}
}
