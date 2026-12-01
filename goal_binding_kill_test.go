package pca

import (
	"math"
	"testing"
)

// An action that cannot be canonicalized must refuse (false), never panic.
func TestGoalGuardExecuteTotalOnUncanonicalizable(t *testing.T) {
	b := goalBindDecision("act", "allow")
	if goalGuardExecute(b, math.NaN()) {
		t.Fatal("a non-canonical executed action was accepted")
	}
	if !goalGuardExecute(b, "act") {
		t.Fatal("the bound action was refused")
	}
}
