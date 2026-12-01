package pca

import (
	"errors"
	"testing"
)

type p7xComparator struct {
	res map[string]any
	err error
}

func (c p7xComparator) Equivalent(string, string) (map[string]any, error) { return c.res, c.err }

func TestP7xGoalRoundTripVerdicts(t *testing.T) {
	g := goalCardKillGoal(jnum(0), []any{})
	cases := []struct {
		name string
		cm   p7xComparator
		want string
	}{
		{"equivalent", p7xComparator{res: map[string]any{"equivalent": true}}, "ok"},
		{"not equivalent", p7xComparator{res: map[string]any{"equivalent": false}}, "escalate"},
		{"comparator error beats an equivalent verdict", p7xComparator{res: map[string]any{"equivalent": true}, err: errors.New("down")}, "escalate"},
	}
	for _, c := range cases {
		if got := GoalRoundTrip(g, "t", GoalDeterministicExplainer, c.cm); got != c.want {
			t.Errorf("%s: %q want %q", c.name, got, c.want)
		}
	}
}

func TestP7xGoalMutateGoalRefusesANonObject(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a non-object goal must be refused")
		}
	}()
	goalMutateGoal("not an object", "drop_prohibit", goalRtKillOntology())
}
