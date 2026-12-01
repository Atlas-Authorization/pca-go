package pca

import "testing"

// A non-membership proof needs its two bracketing leaves to be neighbours in the revocation set.
func TestP2xMeshNonMembershipRequiresAdjacentBrackets(t *testing.T) {
	set := NewRevocationSet("b", "d", "f", "h", "j")
	root := set.Root()
	good, err := set.NonMembershipProof("e")
	if err != nil || !meshNonMembership(root, good, "e") {
		t.Fatalf("the honest proof verifies: %v", err)
	}
	below, err := set.NonMembershipProof("c") // brackets b (index 0) and d (index 1)
	if err != nil {
		t.Fatal(err)
	}
	above, err := set.NonMembershipProof("i") // brackets h (index 3) and j (index 4)
	if err != nil {
		t.Fatal(err)
	}
	// both leaves are genuine and on the correct sides of "e", but b and j are not adjacent
	spread := map[string]any{"size": good["size"], "lo": below["lo"], "hi": above["hi"]}
	if meshNonMembership(root, spread, "e") {
		t.Fatal("brackets that are not adjacent leaves prove nothing")
	}
}
