package pca

import (
	"reflect"
	"testing"
)

func TestP7xCollapseSortsRegexEntries(t *testing.T) {
	old := anResKeys
	defer func() { anResKeys = old }()
	anResKeys = func(map[string]bool) []string { return []string{"re:b", "re:a"} }
	got, ok := anCollapse([]string{"re:b", "re:a"})
	if !ok || !reflect.DeepEqual(got, []string{"re:a", "re:b"}) {
		t.Fatalf("regex entries are sorted: %v %v", got, ok)
	}
}
