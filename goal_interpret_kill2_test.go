package pca

import (
	"strings"
	"testing"
)

func n6uCands() map[string]any {
	return map[string]any{"words": "red or dark blue", "ids": []any{"u_a", "u_b"}, "amounts": []any{}, "counts": []any{}, "domains": []any{},
		"ambiguousAmounts": goalNum(0)}
}

// An empty label between two dots does not extend a dotted run.
func TestN6uGoalDomainsEmptyLabel(t *testing.T) {
	if got := goalInterpretDomains("x..co"); len(got) != 0 {
		t.Errorf("an empty label is not a domain label: %#v", got)
	}
}

func TestN6uGoalHasWordBoundaries(t *testing.T) {
	for _, c := range []struct {
		words, w string
		want     bool
	}{{"zup", "up", false}, {"9up", "up", false}, {"upz", "up", false}, {"up9", "up", false}, {"abc", "", false}, {"é up", "up", true}, {"é", "é", true}} {
		if got := goalInterpretHasWord(c.words, c.w); got != c.want {
			t.Errorf("hasWord(%q,%q) = %v", c.words, c.w, got)
		}
	}
}

// An empty cue list is no cue: a lone unnamed count still fills the slot.
func TestN6uGoalFillSlotEmptyCue(t *testing.T) {
	c := n6uCands()
	c["counts"] = []any{map[string]any{"n": goalNum(5), "before": "", "after": " x"}}
	s := map[string]any{"kind": "count", "name": "max_queries", "cue": []any{}}
	v, reason, ok := goalInterpretFillSlot(s, giOnt(), c, 0, nil)
	m, isMap := v.(map[string]any)
	if !ok || reason != "" || !isMap || m["n"] != goalNum(5) {
		t.Fatalf("%#v %q %v", v, reason, ok)
	}
}

func TestN6uGoalGroundedLists(t *testing.T) {
	c := n6uCands()
	for _, tc := range []struct {
		kind string
		v    any
		want bool
	}{
		{"id_list", []any{"u_a", "u_b"}, true}, {"id_list", []any{"u_a", "zz"}, false}, {"id_list", []any{"zz"}, false}, {"id_list", "u_a", false},
		{"enum_list", []any{"red", "dark_blue"}, true}, {"enum_list", []any{"red", "green"}, false}, {"enum_list", []any{"green"}, false}, {"enum_list", "red", false},
		{"duration", "5s", false}, {"instant", "5s", false},
	} {
		if got := goalGrounded(map[string]any{"kind": tc.kind}, tc.v, c, giOnt()); got != tc.want {
			t.Errorf("%s %#v: %v", tc.kind, tc.v, got)
		}
	}
}

func TestN6uGoalInterpretIn(t *testing.T) {
	if goalInterpretIn("text", "k") || goalInterpretIn(goalNum(1), "k") {
		t.Error("a non-object has no keys")
	}
	if !goalInterpretIn(map[string]any{"k": 1}, "k") || goalInterpretIn(map[string]any{"j": 1}, "k") {
		t.Error("an object has its own keys")
	}
}

// Two templates matched by phrases of equal length stay in template order in the question.
func TestN6uGoalRuleTieKeepsTemplateOrder(t *testing.T) {
	ont := map[string]any{"types": []any{}, "templates": []any{
		map[string]any{"id": "a", "title": "Alpha", "phrases": []any{"refund"}},
		map[string]any{"id": "b", "title": "Beta", "phrases": []any{"cancel"}}}}
	req := map[string]any{"principal": "p1", "text": "refund and cancel", "ontology": ont}
	d := goalRuleInterpreter("rule", nil).interpret(req)
	holes := anlReqList(anlGet(anlGet(d, "goal"), "holes"))
	if len(holes) != 1 || anlGet(holes[0], "q") != `Is this "Alpha" or "Beta"?` {
		t.Fatalf("%#v", holes)
	}
}

func TestN6uGoalLlmCompletionPanicIsAModelError(t *testing.T) {
	req := map[string]any{"principal": "p1", "text": "x", "ontology": map[string]any{"types": []any{}, "templates": []any{}}}
	d := goalLlmInterpreter("m", "f", func(GoalPrompt) (string, error) { panic("boom") }, false, nil).interpret(req)
	notes := anlReqList(anlGet(d, "notes"))
	if len(notes) != 1 || !strings.HasPrefix(notes[0].(string), "model error: ") {
		t.Fatalf("%#v", notes)
	}
}

func TestN6uGoalReplayNonStringRecording(t *testing.T) {
	p := GoalPrompt{System: "s", User: "u"}
	rec := map[string]any{goalPromptKey("m", p): goalNum(5)}
	if s, err := goalReplayCompletion("m", rec)(p); err == nil || err.Error() != "recorded output is not a string" || s != "" {
		t.Fatalf("%q %v", s, err)
	}
	rec = map[string]any{goalPromptKey("m", p): "out"}
	if s, err := goalReplayCompletion("m", rec)(p); err != nil || s != "out" {
		t.Fatalf("%q %v", s, err)
	}
}
