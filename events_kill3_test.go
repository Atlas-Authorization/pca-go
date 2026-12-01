package pca

import "testing"

func TestM4xBuildStepUpEventRefusesABrokenActor(t *testing.T) {
	bad := "\xff"
	if _, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: 1, Tier: 2, Verb: "v", Resource: "r", Actor: &bad}); err == nil || err.Error() != "buildStepUpEvent: actor must be a well-formed string" {
		t.Fatalf("%v", err)
	}
	ok := "alice"
	if _, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: 1, Tier: 2, Verb: "v", Resource: "r", Actor: &ok}); err != nil {
		t.Fatalf("a well-formed actor is accepted: %v", err)
	}
}
