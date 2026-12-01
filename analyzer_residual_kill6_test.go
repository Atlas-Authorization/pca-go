package pca

import (
	"sort"
	"strings"
	"testing"
)

func TestP4xResidualWhatMayIDoFreshResourceFirstSkipsOnlyItself(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{map[string]any{"verb": "a", "resource": "*"}},
		"vetoes":     []any{map[string]any{"id": "v1", "kind": "approval", "when": map[string]any{"verb": "a", "resource": "docs"}}},
	}
	old := anlResKeys
	defer func() { anlResKeys = old }()
	sawFresh := false
	anlResKeys = func(m map[string]*anlResFlags) []string {
		keys := []string{}
		for k := range m {
			keys = append(keys, k)
			if strings.HasPrefix(k, "\x00") {
				sawFresh = true
			}
		}
		sort.Strings(keys) // fresh names start with NUL, so they come before docs
		return keys
	}
	res := anlWhatMayIDo(policy, kill5ResVerbs(), nil, nil)
	if !sawFresh {
		t.Fatalf("precondition: a fresh resource must be visited")
	}
	rs := res[0].(map[string]any)["resources"].(map[string]any)
	if got := rs["withApproval"].([]any); len(got) != 1 || got[0] != "docs" {
		t.Errorf("withApproval %v", rs["withApproval"])
	}
}
