package pca

import "testing"

// The exported wrapper reports a failure of the questions computation as an error instead of swallowing it.
func TestP4xGoalQuestionsWrapperReportsErrors(t *testing.T) {
	if r, err := GoalQuestions("not a list of readings", GoalDisambOpts{}); err == nil || r != nil {
		t.Fatalf("a malformed readings value must be an error: %v %v", r, err)
	}
	goalKillQuestionsCase(t, func(readings, ont any, _ []any) {
		r, err := GoalQuestions(readings, GoalDisambOpts{Ont: ont})
		if err != nil || len(r) == 0 {
			t.Fatalf("valid readings give questions: %d %v", len(r), err)
		}
	})
}
