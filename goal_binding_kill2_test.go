package pca

import (
	"math"
	"testing"
)

func TestP1xGoalOpenCommitRefusesANonStringCommit(t *testing.T) {
	_, err := anlTry(func() any { return goalOpenCommit(1.0, "g", "p", "s") })
	if err == nil {
		t.Fatal("a non-string commit must panic")
	}
	c := goalGoalCommit("g", "p", "s")
	if !goalOpenCommit(c, "g", "p", "s") || goalOpenCommit(c, "g", "p", "t") {
		t.Fatal("a commit opens only to its own salt")
	}
}

func TestP1xGoalBindDecisionReportsAnUncanonicalAction(t *testing.T) {
	r, err := GoalBindDecision(math.NaN(), "allow")
	if err == nil {
		t.Fatalf("an action that cannot be canonicalized must be an error: %v", r)
	}
	if r, err = GoalBindDecision("act", "allow"); err != nil || r["decision"] != "allow" {
		t.Fatalf("%v %v", r, err)
	}
}
