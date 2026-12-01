package pca

import "testing"

func TestGoalOntologiesUnreadableDataThrows(t *testing.T) {
	saved := goalOntologiesJSON
	defer func() { goalOntologiesJSON = saved }()
	for _, bad := range []string{"{not json", "[]"} {
		goalOntologiesJSON = []byte(bad)
		func() {
			defer func() {
				r := recover()
				e, ok := r.(*anlThrow)
				if !ok || e.msg != "goal_ontologies.json is unreadable" {
					t.Fatalf("%q: recovered %v", bad, r)
				}
			}()
			GoalShippedOntology("email")
		}()
	}
}
