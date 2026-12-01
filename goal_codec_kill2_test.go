package pca

import (
	"reflect"
	"testing"
)

func TestN1zGoalCodecNegativeLengthAndSelectorTag(t *testing.T) {
	if m := kcMsg(func() { kcReader(goalIn(-1)).list(func() any { return nil }) }); m != "negative length" {
		t.Errorf("list: %s", m)
	}
	if m := kcMsg(func() { goalDRes(kcReader(goalK(999))) }); m != "bad resource selector tag 999" {
		t.Errorf("selector: %s", m)
	}
}

func TestN1zGoalCodecGoalTargetAndSelectionRefusals(t *testing.T) {
	head := GoalTape{goalK(480), goalIn(1), kcS("p"), kcS("o"), kcS("n"), goalIn(0), goalIn(0)}
	proh := append(append(GoalTape{}, head...), goalIn(1), goalK(392), kcS("pid"), goalK(999))
	if m := kcMsg(func() { goalDecodeGoal(proh) }); m != "bad prohibit target" {
		t.Errorf("prohibit target: %s", m)
	}
	bound := append(append(GoalTape{}, head...), goalIn(0), goalIn(1), goalK(451), kcS("b"), goalK(999))
	if m := kcMsg(func() { goalDecodeGoal(bound) }); m != "bad selection" {
		t.Errorf("selection: %s", m)
	}
}

func TestN1zGoalCodecPublicWrappersReturnTheirResult(t *testing.T) {
	ont, err := GoalEncodeOntology(map[string]any{"verbs": []any{}, "rels": []any{}})
	if err != nil || !reflect.DeepEqual(ont, GoalTape{goalK(510), goalIn(0), goalIn(0)}) {
		t.Errorf("ontology: %v %v", ont, err)
	}
	act, err := GoalEncodeAct(map[string]any{"verb": "v", "res": "r", "params": map[string]any{}, "t": 5.0, "sess": "s", "prin": "p", "org": "o", "agent": "a", "depth": 2.0})
	wantAct := GoalTape{goalK(530), kcS("v"), kcS("r"), goalIn(0), goalIn(5), kcS("s"), kcS("p"), kcS("o"), kcS("a"), goalIn(2)}
	if err != nil || !reflect.DeepEqual(act, wantAct) {
		t.Errorf("act: %v %v", act, err)
	}
	hist, err := GoalEncodeHist(map[string]any{"adms": []any{}, "last": 3.0, "aggs": map[string]any{}})
	if err != nil || !reflect.DeepEqual(hist, GoalTape{goalK(541), goalIn(0), goalIn(3), goalIn(0)}) {
		t.Errorf("hist: %v %v", hist, err)
	}
	goal := map[string]any{"v": 1.0, "principal": "p", "ontDigest": "o", "nlDigest": "n", "sources": []any{}, "grants": []any{}, "prohibits": []any{}, "bounds": []any{},
		"validity": map[string]any{"notBefore": 1.0, "notAfter": 2.0, "maxIdle": 3.0}, "deleg": map[string]any{"maxDepth": 4.0, "narrowOnly": true, "mayTouch": []any{}},
		"escalateOn": []any{}, "wildcardAck": []any{}, "holes": []any{}}
	tape, err := GoalEncodeGoal(goal)
	wantGoal := GoalTape{goalK(480), goalIn(1), kcS("p"), kcS("o"), kcS("n"), goalIn(0), goalIn(0), goalIn(0), goalIn(0),
		goalK(460), goalIn(1), goalIn(2), goalIn(3), goalK(461), goalIn(4), goalIn(1), goalIn(0), goalIn(0), goalIn(0), goalIn(0)}
	if err != nil || !reflect.DeepEqual(tape, wantGoal) {
		t.Fatalf("goal: %v %v", tape, err)
	}
	g, err := GoalDecodeGoal(wantGoal)
	if err != nil || g == nil || g["principal"] != "p" || g["ontDigest"] != "o" || g["nlDigest"] != "n" {
		t.Errorf("decode goal: %v %v", g, err)
	}
	if d, _ := g["deleg"].(map[string]any); d["narrowOnly"] != true || d["maxDepth"] != goalNum(4) {
		t.Errorf("deleg: %v", g["deleg"])
	}
	pol, err := GoalDecodePolicy(GoalTape{goalK(650), goalIn(0), goalIn(0), goalIn(0), goalIn(0), goalK(460), goalIn(1), goalIn(2), goalIn(3), goalK(461), goalIn(4), goalIn(0), goalIn(0)})
	if err != nil || pol == nil || pol["validity"].(map[string]any)["maxIdle"] != goalNum(3) {
		t.Errorf("decode policy: %v %v", pol, err)
	}
}
