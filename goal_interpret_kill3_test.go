package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestK12xGoalDraftSortsHolesByID(t *testing.T) {
	ont := map[string]any{"types": []any{}, "templates": []any{}}
	req := map[string]any{"principal": "p1", "text": "t", "ontology": ont}
	holes := []any{goalInterpretHole("zeta", "q1"), goalInterpretHole("alpha", "q2"), goalInterpretHole("mid", "q3")}
	d := goalInterpretDraft(req, holes, []any{}, "id", "rule", true, nil)
	got := anlReqList(anlGet(anlGet(d, "goal"), "holes"))
	if len(got) != 3 || anlGet(got[0], "hid") != "alpha" || anlGet(got[1], "hid") != "mid" || anlGet(got[2], "hid") != "zeta" {
		t.Fatalf("holes are sorted by id: %v", got)
	}
	if anlGet(holes[0], "hid") != "zeta" {
		t.Fatal("the caller's list must not be reordered")
	}
}

func TestK12xGoalGroundedMoneyRefusesAmbiguousAmounts(t *testing.T) {
	ont := giExtractOnt()
	clean := goalExtractCandidates("pay $12.50", ont, nil)
	am := goalInterpretMaps(clean["amounts"])
	if len(am) != 1 {
		t.Fatalf("precondition: %v", am)
	}
	v := map[string]any{"ccy": am[0]["ccy"], "minor": am[0]["minor"]}
	s := map[string]any{"kind": "money"}
	if !goalGrounded(s, v, clean, ont) {
		t.Fatal("precondition: an unambiguous amount grounds")
	}
	amb := goalExtractCandidates("pay $12.50 and $1.234", ont, nil)
	if jsF(amb["ambiguousAmounts"]) != 1 || len(goalInterpretMaps(amb["amounts"])) != 1 {
		t.Fatalf("precondition: %v", amb)
	}
	if goalGrounded(s, v, amb, ont) {
		t.Fatal("a text with a malformed amount must never ground a money slot")
	}
}

func TestK12xGoalReplayMissingRecording(t *testing.T) {
	p := GoalPrompt{System: "s", User: "u"}
	s, err := goalReplayCompletion("m", map[string]any{})(p)
	if err == nil || s != "" || !strings.HasPrefix(err.Error(), "no recorded output for m ") || len(err.Error()) != len("no recorded output for m ")+12 {
		t.Fatalf("%q %v", s, err)
	}
}

func TestK12xGoalRecordingCompletion(t *testing.T) {
	p := GoalPrompt{System: "s", User: "u"}
	store := map[string]string{}
	boom := errors.New("boom")
	if s, err := goalRecordingCompletion("m", func(GoalPrompt) (string, error) { return "partial", boom }, store)(p); err != boom || s != "" || len(store) != 0 {
		t.Fatalf("a failed completion records nothing: %q %v %v", s, err, store)
	}
	if s, err := goalRecordingCompletion("m", func(GoalPrompt) (string, error) { return "out", nil }, store)(p); err != nil || s != "out" {
		t.Fatalf("%q %v", s, err)
	}
	if store[goalPromptKey("m", p)] != "out" || len(store) != 1 {
		t.Fatalf("the output is recorded under the prompt key: %v", store)
	}
}
