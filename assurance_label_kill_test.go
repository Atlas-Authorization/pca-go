package pca

import (
	"reflect"
	"testing"
)

func TestRefreshAssuranceKeepsNamesUniqueAndOrdered(t *testing.T) {
	rep := AssuranceReport{names: []string{"a", "b", "c"}, by: map[string]CheckAssurance{
		"a": {Outcome: "pass", Level: "hardware"}, "b": {Outcome: "pass"}, "c": {Outcome: "pass", Level: "software"}}}
	out := RefreshAssurance(rep, []NamedStatus{{"a", "fail"}, {"d", "pass"}, {"b", "fail"}})
	if got := out.Names(); !reflect.DeepEqual(got, []string{"a", "b", "c", "d"}) {
		t.Errorf("names %v", got)
	}
	if got := rep.Names(); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("the argument's names changed: %v", got)
	}
}
