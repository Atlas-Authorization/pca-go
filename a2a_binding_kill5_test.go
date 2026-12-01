package pca

import "testing"

// A panic inside the verification is recovered and reports no human presence.
func TestP5xA2AHumanPresentRecoversPanic(t *testing.T) {
	f := n2wMandate(t, nil)
	set, pcaH := n2wHumanSet(t, f.pca)
	if !a2acHumanPresent(pcaH, set) {
		t.Fatal("precondition: the fixture is human-present")
	}
	orig := a2acThresholdMessage
	defer func() { a2acThresholdMessage = orig }()
	a2acThresholdMessage = func(map[string]any) ([]byte, error) { panic("boom") }
	if a2acHumanPresent(pcaH, set) {
		t.Fatal("a panic must not count as human presence")
	}
}
