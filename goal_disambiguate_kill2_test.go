package pca

import (
	"reflect"
	"testing"
)

func TestKill2DisambH2Edges(t *testing.T) {
	for _, c := range []struct{ p, want float64 }{{0, 0}, {1, 0}, {-0.5, 0}, {1.5, 0}, {0.5, 1}} {
		if got := goalDisambH2(c.p); got != c.want {
			t.Errorf("H2(%v) = %v, want %v", c.p, got, c.want)
		}
	}
	if got := goalDisambH2(0.25); got <= 0.81 || got >= 0.82 {
		t.Errorf("H2(0.25) = %v", got)
	}
}

// goalKillQuestionsCase runs f on a fresh copy of a corpus case with two readings that split on several witnesses.
func goalKillQuestionsCase(t *testing.T, f func(readings, ont any, verbs []any)) {
	t.Helper()
	seen := false
	baseEachOrdered(t, "ref-goal-nversion.json.gz", func(c *baseCase) {
		if c.Fn != "questions" || c.Name != "questions/27" {
			return
		}
		seen = true
		ont := vecArg(c.Args, 1)
		f(vecArg(c.Args, 0), ont, anlReqList(anlGet(ont, "verbs")))
	})
	if !seen {
		t.Fatal("corpus case questions/27 not found")
	}
}

func goalKillSetClass(verbs []any, cls any) {
	for _, v := range verbs {
		if m, ok := v.(map[string]any); ok {
			m["cls"] = cls
		}
	}
}

func goalKillScores(qs []any) []float64 {
	out := make([]float64, len(qs))
	for i, q := range qs {
		out[i], _ = q.(map[string]any)["score"].(float64)
	}
	return out
}

// With no risk function the class of the verb sets the risk weight; an unknown class gets the maximum.
func TestKill2QuestionsDefaultRiskByClass(t *testing.T) {
	for cls, want := range map[string]float64{"read": 1, "reversible": 2, "external_send": 8, "irreversible": 10, "no-such-class": 10} {
		goalKillQuestionsCase(t, func(readings, ont any, verbs []any) {
			goalKillSetClass(verbs, cls)
			scores := goalKillScores(goalQuestions(readings, GoalDisambOpts{Ont: ont}))
			if len(scores) == 0 {
				t.Fatal("no questions")
			}
			for _, s := range scores {
				if s != want {
					t.Fatalf("class %q: score %v, want %v", cls, s, want)
				}
			}
		})
	}
}

// The mass of each witness multiplies the score, and equal scores order by id; scores one apart still order by score.
func TestKill2QuestionsMassAndOrder(t *testing.T) {
	goalKillQuestionsCase(t, func(readings, ont any, _ []any) {
		base := goalQuestions(readings, GoalDisambOpts{Ont: ont, RiskOf: func(any) float64 { return 1 }})
		if len(base) < 2 {
			t.Fatalf("need two questions, got %d", len(base))
		}
		last := base[len(base)-1].(map[string]any)
		bigID, bigAct := last["id"], last["act"]
		for i, q := range base[1:] {
			if utf16Less(q.(map[string]any)["id"].(string), base[i].(map[string]any)["id"].(string)) {
				t.Fatalf("equal scores are not ordered by id: %v", base)
			}
		}
		got := goalQuestions(readings, GoalDisambOpts{Ont: ont, RiskOf: func(any) float64 { return 1 }, MassOf: func(a any) float64 {
			if reflect.DeepEqual(a, bigAct) {
				return 2
			}
			return 1
		}})
		if len(got) != len(base) {
			t.Fatalf("question count %d vs %d", len(got), len(base))
		}
		first := got[0].(map[string]any)
		if first["id"] != bigID || first["score"] != 2.0 {
			t.Fatalf("the heaviest question must come first: %v", first)
		}
		for i, q := range got[1:] {
			m := q.(map[string]any)
			if m["score"] != 1.0 {
				t.Fatalf("score %v", m["score"])
			}
			if i > 0 && utf16Less(m["id"].(string), got[i].(map[string]any)["id"].(string)) {
				t.Fatalf("ties are not ordered by id")
			}
		}
	})
}
