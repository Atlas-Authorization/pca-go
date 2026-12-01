package pca

import (
	"reflect"
	"testing"
)

func p5xWitnessModel(vetoes, tighten, meets []any) map[string]any {
	return map[string]any{"predicates": []any{map[string]any{"verb": "read", "resource": "*"}},
		"vetoes": vetoes, "tighten": tighten, "meets": meets, "caveatSat": true}
}

func p5xWitnessAction() map[string]any {
	return map[string]any{"verb": "read", "resource": "doc", "params": map[string]any{}}
}

func TestP5xWitnessEscalatedByApprovalVetoNamesTheVeto(t *testing.T) {
	model := p5xWitnessModel(
		[]any{map[string]any{"id": "v1", "kind": "approval"}},
		[]any{map[string]any{"id": "t1", "signal": "approval"}}, []any{})
	w := AnalyzerWitnessOf(model, p5xWitnessAction())
	if w["decision"] != "escalate" {
		t.Fatalf("decision: %v", w["decision"])
	}
	if win := w["winner"].(map[string]any); win["kind"] != "veto" || win["id"] != "v1" {
		t.Fatalf("winner: %v", win)
	}
	if !reflect.DeepEqual(w["also"], []any{"permit[0]", "t1"}) {
		t.Fatalf("also: %v", w["also"])
	}
}

func TestP5xWitnessEscalatedByTightenNamesTheFirstTightenRule(t *testing.T) {
	// neither rule has a when: both apply
	model := p5xWitnessModel([]any{}, []any{
		map[string]any{"id": "t1", "signal": "approval"},
		map[string]any{"id": "t2", "signal": "approval"}}, []any{})
	w := AnalyzerWitnessOf(model, p5xWitnessAction())
	if w["decision"] != "escalate" {
		t.Fatalf("decision: %v", w["decision"])
	}
	if win := w["winner"].(map[string]any); win["kind"] != "tighten" || win["id"] != "t1" {
		t.Fatalf("winner: %v", win)
	}
	if !reflect.DeepEqual(w["also"], []any{"permit[0]", "t2"}) {
		t.Fatalf("also: %v", w["also"])
	}
	one := p5xWitnessModel([]any{}, []any{map[string]any{"id": "only", "signal": "approval"}}, []any{})
	w = AnalyzerWitnessOf(one, p5xWitnessAction())
	if win := w["winner"].(map[string]any); win["kind"] != "tighten" || win["id"] != "only" {
		t.Fatalf("a single tighten rule wins: %v", win)
	}
}

func TestP5xWitnessEscalatedOnlyByAMeetHasNoTightenID(t *testing.T) {
	inner := p5xWitnessModel([]any{}, []any{map[string]any{"id": "ti", "signal": "approval"}}, []any{})
	model := p5xWitnessModel([]any{}, []any{}, []any{inner})
	w := AnalyzerWitnessOf(model, p5xWitnessAction())
	if w["decision"] != "escalate" {
		t.Fatalf("decision: %v", w["decision"])
	}
	win := w["winner"].(map[string]any)
	if win["kind"] != "tighten" || win["id"] != nil {
		t.Fatalf("winner: %v", win)
	}
}
