package pca

import "testing"

func TestN2xBuildStepUpEventRefusesBadTypeOrTierEachAlone(t *testing.T) {
	if _, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: 1, Tier: 1}); err == nil || err.Error() != "buildStepUpEvent: unknown event type or tier" {
		t.Errorf("a valid type with tier 1: %v", err)
	}
	if _, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: 1, Tier: 4}); err == nil {
		t.Error("a valid type with tier 4 was accepted")
	}
	if _, err := BuildStepUpEvent(StepUpEvent{Type: "nope", At: 1, Tier: 2}); err == nil || err.Error() != "buildStepUpEvent: unknown event type or tier" {
		t.Errorf("an unknown type with tier 2: %v", err)
	}
	if _, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: 1, Tier: 3}); err != nil {
		t.Errorf("tier 3: %v", err)
	}
}

func TestN2xBuildStepUpEventRefusesBadVerbOrResourceEachAlone(t *testing.T) {
	const want = "buildStepUpEvent: action must carry well-formed verb and resource strings"
	bad := "\xff"
	if _, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: 1, Tier: 2, Verb: bad, Resource: "r"}); err == nil || err.Error() != want {
		t.Errorf("bad verb: %v", err)
	}
	if _, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: 1, Tier: 2, Verb: "v", Resource: bad}); err == nil || err.Error() != want {
		t.Errorf("bad resource: %v", err)
	}
}

func TestN2xParseEventRefusesNonNumericAt(t *testing.T) {
	_, err := ParseEvent(`{"id":"x","type":"step_up.created","at":"soon"}`)
	if err == nil || err.Error() != "parseEvent: bad at" {
		t.Fatalf("%v", err)
	}
}

func TestN2xSignatureHeaderNeedsBothTimestampAndSignature(t *testing.T) {
	if _, _, ok := parseSignatureHeader("t=5"); ok {
		t.Error("a header with no v1 was accepted")
	}
	if _, _, ok := parseSignatureHeader("v1=aa"); ok {
		t.Error("a header with no t was accepted")
	}
}
