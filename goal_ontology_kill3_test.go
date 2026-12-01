package pca

import (
	"reflect"
	"testing"
)

func TestM5xGoalOntologyRefsCondThroughNot(t *testing.T) {
	c := map[string]any{"k": "not", "c": map[string]any{"k": "cmp",
		"l": map[string]any{"k": "slot", "slot": "s1"}, "r": map[string]any{"k": "lit"}}}
	if got := goalOntologyRefsCond(c); !reflect.DeepEqual(got, []any{"s1"}) {
		t.Fatalf("got %v", got)
	}
}

func TestM5xGoalOntologyForGoalKeepsRels(t *testing.T) {
	o := goalKillParse(t, `{"verbs":[{"id":"pay","effect":"irreversible","params":{"amount":{"kind":"money","ccys":["USD"]}}}]}`)
	g := goalKillParse(t, `{"grants":[],"prohibits":[],"escalateOn":[],"bounds":[]}`)
	got, err := GoalOntologyForGoal(o, g, []any{"r1"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got["rels"], []any{"r1"}) {
		t.Fatalf("rels: %v", got["rels"])
	}
}
