package pca

import (
	"reflect"
	"testing"
)

func TestP6xNvIntersectWithAnyKeepsTheOtherSideAsIs(t *testing.T) {
	one := map[string]any{"k": "all_of", "parts": []any{lane1NvExact()}}
	if got := goalNvIntersect(one, lane1NvAny()); !reflect.DeepEqual(got, one) {
		t.Fatalf("intersect with any on the right: %v", got)
	}
	if got := goalNvIntersect(lane1NvAny(), one); !reflect.DeepEqual(got, one) {
		t.Fatalf("intersect with any on the left: %v", got)
	}
}

func TestP6xNvConjWithTrueKeepsTheOtherSideAsIs(t *testing.T) {
	tr := map[string]any{"k": "true"}
	c := map[string]any{"k": "not", "a": tr}
	if got := goalNvConj(tr, c); !reflect.DeepEqual(got, c) {
		t.Fatalf("true on the left: %v", got)
	}
	if got := goalNvConj(c, tr); !reflect.DeepEqual(got, c) {
		t.Fatalf("true on the right: %v", got)
	}
}

func TestP6xNvMeetMaxIdleOfOneCounts(t *testing.T) {
	idle := func(n float64) map[string]any {
		return lane1NvGoal(map[string]any{"validity": map[string]any{"notBefore": 0.0, "notAfter": 100.0, "maxIdle": n}})
	}
	v := lane1NvMeet(t, idle(1), idle(0))["validity"].(map[string]any)
	if v["maxIdle"] != 1.0 {
		t.Fatalf("an idle limit of 1 is positive: %v", v["maxIdle"])
	}
}

func TestP6xNvSplitHoleFallbackQuestionWhenNothingSplits(t *testing.T) {
	goalKillQuestionsCase(t, func(readings, ont any, _ []any) {
		rs := anlReqList(readings)
		g0 := anlSpread(anlGet(rs[0], "goal"))
		g1 := anlSpread(g0)
		r0, r1 := anlSpread(rs[0]), anlSpread(rs[1])
		r0["goal"], r1["goal"] = g0, g1
		pair := []any{r0, r1}
		opts := GoalDisambOpts{Ont: ont, MassThreshold: -1.0}
		if qs := goalQuestions(pair, opts); len(qs) != 0 {
			t.Fatalf("identical readings ask nothing, got %d", len(qs))
		}
		res, err := GoalNVersion(pair, opts)
		if err != nil {
			t.Fatal(err)
		}
		hs := res["disagreementHoles"].([]any)
		last := hs[len(hs)-1].(map[string]any)
		if last["hid"] != "nv:split" || last["q"] != "The readings disagree." {
			t.Fatalf("split hole %v", last)
		}
	})
}
