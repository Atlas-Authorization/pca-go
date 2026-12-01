package pca

import (
	"errors"
	"reflect"
	"testing"
)

func TestP7xGoalHasWordBoundaryClasses(t *testing.T) {
	for _, c := range []struct {
		words, w string
		want     bool
	}{{"aup", "up", false}, {"0up", "up", false}, {"upa", "up", false}, {"up0", "up", false}, {"aéb", "", false}} {
		if got := goalInterpretHasWord(c.words, c.w); got != c.want {
			t.Errorf("hasWord(%q,%q) = %v", c.words, c.w, got)
		}
	}
}

func TestP7xGoalSlotStemsDropShortStems(t *testing.T) {
	got := goalSlotStems(map[string]any{"name": "max_ab_queries"})
	if !reflect.DeepEqual(got, []string{"queri"}) {
		t.Fatalf("a two letter stem names nothing: %v", got)
	}
}

func TestP7xGoalCountAfterDotIsNotACount(t *testing.T) {
	if got := giCounts(t, ".5"); len(got) != 0 {
		t.Fatalf("a number right after a point at the start is a decimal part: %v", got)
	}
}

func p7xCands(ids []any, counts []any) map[string]any {
	return map[string]any{"words": "", "ids": ids, "amounts": []any{}, "counts": counts, "domains": []any{}, "ambiguousAmounts": goalNum(0)}
}

func TestP7xGoalFillSlotCountWithoutCueTakesTheLoneCount(t *testing.T) {
	c := p7xCands([]any{}, []any{map[string]any{"n": goalNum(5), "before": "", "after": " x"}})
	s := map[string]any{"kind": "count", "name": "max_queries"}
	v, reason, ok := goalInterpretFillSlot(s, giOnt(), c, 0, nil)
	m, isMap := v.(map[string]any)
	if !ok || reason != "" || !isMap || m["n"] != goalNum(5) {
		t.Fatalf("%#v %q %v", v, reason, ok)
	}
}

func TestP7xGoalFillSlotIDUsesTheFirstTypeOfThatID(t *testing.T) {
	ont := map[string]any{"types": []any{
		map[string]any{"id": "user", "id_prefix": "u_"},
		map[string]any{"id": "user", "id_prefix": "v_"}}}
	c := p7xCands([]any{"u_a", "v_b"}, []any{})
	v, reason, ok := goalInterpretFillSlot(map[string]any{"kind": "id", "of": "user"}, ont, c, 0, nil)
	if !ok || reason != "" || v != "u_a" {
		t.Fatalf("%#v %q %v", v, reason, ok)
	}
}

func TestP7xGoalInterpretWithTextCarriesSourceDigests(t *testing.T) {
	out := goalInterpretWithText(map[string]any{"x": goalNum(1)}, map[string]any{"text": "t", "sources": []any{"s1"}})
	if !reflect.DeepEqual(out["sources"], []any{goalSourceDigest("s1")}) {
		t.Fatalf("sources: %#v", out["sources"])
	}
}

func p7xFetch(body any, err error) GoalFetch {
	return func(string, GoalFetchInit) (GoalFetchResponse, error) {
		return GoalFetchResponse{Ok: true, Body: body}, err
	}
}

func TestP7xGoalVendorErrorRedactsKeyAndReturnsNoText(t *testing.T) {
	s, err := GoalOpenaiCompletion("sk-123", "m", p7xFetch(nil, errors.New("boom sk-123")), "")(GoalPrompt{System: "s", User: "u"})
	if s != "" || err == nil || err.Error() != "boom [redacted]" {
		t.Fatalf("%q %v", s, err)
	}
}

func TestP7xGoalAnthropicKeepsOnlyTextBlocks(t *testing.T) {
	body := map[string]any{"content": []any{
		map[string]any{"type": "image", "text": "X"},
		map[string]any{"type": "text", "text": "y"}}}
	s, err := GoalAnthropicCompletion("k", "m", p7xFetch(body, nil), 1024)(GoalPrompt{System: "s", User: "u"})
	if err != nil || s != "y" {
		t.Fatalf("%q %v", s, err)
	}
}

func TestP7xGoalOpenaiChoiceWithoutMessageIsEmpty(t *testing.T) {
	body := map[string]any{"choices": []any{map[string]any{}}}
	s, err := GoalOpenaiCompletion("k", "m", p7xFetch(body, nil), "")(GoalPrompt{System: "s", User: "u"})
	if err != nil || s != "" {
		t.Fatalf("%q %v", s, err)
	}
}

func TestP7xGoalExportedFormsReturnTheError(t *testing.T) {
	if _, err := GoalExtractCandidates("", map[string]any{"types": []any{map[string]any{"id_prefix": goalNum(5)}}}, nil); err == nil {
		t.Error("ExtractCandidates: a non-string prefix is an error")
	}
	if _, err := GoalSlotStems(map[string]any{"name": goalNum(5)}); err == nil {
		t.Error("SlotStems: a non-string name is an error")
	}
	if _, err := GoalFillTemplate(map[string]any{"slots": "x"}, map[string]any{"types": []any{}}, "", nil); err == nil {
		t.Error("FillTemplate: slots that are not a list is an error")
	}
	if _, err := GoalBuildPrompt(map[string]any{"ontology": map[string]any{"templates": "x"}}, false); err == nil {
		t.Error("BuildPrompt: templates that are not a list is an error")
	}
	if _, err := GoalGrounded(map[string]any{"kind": "count"}, nil, map[string]any{}, nil); err == nil {
		t.Error("Grounded: candidates without words is an error")
	}
}
