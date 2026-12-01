package pca

import "testing"

// A single-leaf tree has an empty (non-nil) path, so the proof encodes as [] and never null.
func TestN6xMerkleProofSingleLeafPathIsEmptyNotNil(t *testing.T) {
	p, err := MerkleProof([]any{"only"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	path, ok := p["path"].([]any)
	if !ok || path == nil || len(path) != 0 {
		t.Fatalf("path = %#v", p["path"])
	}
}
