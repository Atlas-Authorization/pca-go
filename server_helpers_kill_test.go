package pca

import (
	"net/http"
	"strings"
	"testing"
)

func TestUndoAdmissionErrorStructForms(t *testing.T) {
	comp := UndoCompensation{Verb: "refund"}
	const idMsg = "admission id must be a non-empty string of at most 128 characters"
	const weMsg = "admission window_end must be a non-negative safe integer"
	const verbMsg = "admission compensation.verb must be a non-empty string"
	const objMsg = "an admission must be an object"
	if got := UndoAdmissionError(UndoAdmission{ID: "a", WindowEnd: 0, Compensation: comp}); got != "" {
		t.Fatalf("a value admission with window_end 0 is usable, got %q", got)
	}
	if got := UndoAdmissionError(&UndoAdmission{ID: strings.Repeat("a", 128), WindowEnd: 9007199254740991, Compensation: comp}); got != "" {
		t.Fatalf("a 128-character id and the largest safe window_end are usable, got %q", got)
	}
	if got := UndoAdmissionError(&UndoAdmission{ID: strings.Repeat("a", 129), WindowEnd: 1, Compensation: comp}); got != idMsg {
		t.Fatalf("129 characters: %q", got)
	}
	if got := UndoAdmissionError(UndoAdmission{ID: "", WindowEnd: 1, Compensation: comp}); got != idMsg {
		t.Fatalf("empty id: %q", got)
	}
	if got := UndoAdmissionError(UndoAdmission{ID: "a", WindowEnd: -1, Compensation: comp}); got != weMsg {
		t.Fatalf("negative window_end: %q", got)
	}
	if got := UndoAdmissionError(UndoAdmission{ID: "a", WindowEnd: 9007199254740992, Compensation: comp}); got != weMsg {
		t.Fatalf("window_end past 2^53-1: %q", got)
	}
	if got := UndoAdmissionError(UndoAdmission{ID: "a", WindowEnd: 1}); got != verbMsg {
		t.Fatalf("empty verb: %q", got)
	}
	var nilAdm *UndoAdmission
	if got := UndoAdmissionError(nilAdm); got != objMsg {
		t.Fatalf("nil pointer: %q", got)
	}
	if got := UndoAdmissionError("x"); got != objMsg {
		t.Fatalf("a string: %q", got)
	}
}

func TestUndoAdmissionErrorMapForm(t *testing.T) {
	const idMsg = "admission id must be a non-empty string of at most 128 characters"
	mk := func(id any) map[string]any {
		return map[string]any{"id": id, "window_end": float64(5), "compensation": map[string]any{"verb": "v"}}
	}
	if got := UndoAdmissionError(mk(strings.Repeat("a", 128))); got != "" {
		t.Fatalf("128 characters: %q", got)
	}
	if got := UndoAdmissionError(mk(strings.Repeat("a", 129))); got != idMsg {
		t.Fatalf("129 characters: %q", got)
	}
	if got := UndoAdmissionError(mk(7.0)); got != idMsg {
		t.Fatalf("non-string id: %q", got)
	}
}

func TestPcaStateKeyDefaultsByAudience(t *testing.T) {
	aud := "https://x/y"
	if got := PcaStateKey("g", "h", "", nil); got != "g:h" {
		t.Fatalf("no audience: %q", got)
	}
	if got := PcaStateKey("g", "h", "", &aud); got != "aud:https%3A%2F%2Fx%2Fy:g:h" {
		t.Fatalf("audience given: %q", got)
	}
	if got := PcaStateKey("g", "h", "grant-holder", &aud); got != "g:h" {
		t.Fatalf("explicit grant-holder: %q", got)
	}
}

func TestDefaultEscalationAnswerReadsTheBody(t *testing.T) {
	r, err := http.NewRequest("POST", "http://x/", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := DefaultEscalationAnswer(r, []byte(`{"escalation_answer":{"a":1}}`)).(map[string]any)
	if !ok || got["a"] != float64(1) {
		t.Fatalf("body answer: %v", got)
	}
	if DefaultEscalationAnswer(r, nil) != nil {
		t.Fatal("no body, no header: no answer")
	}
}
