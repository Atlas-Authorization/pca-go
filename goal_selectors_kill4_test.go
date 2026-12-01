package pca

import "testing"

func TestP6xSelResolveRoleNeedsTheVerbInBothTheCatalogAndTheOntology(t *testing.T) {
	onlyInOnt := map[string]any{"known": []any{}, "verbs": []any{}}
	if r := goalResolveRole(l2cSelOnt(), onlyInOnt, "v1", "recipient"); r != nil {
		t.Fatalf("a verb missing from the catalog: %v", r)
	}
	onlyInCat := map[string]any{"verbs": []any{}}
	if r := goalResolveRole(onlyInCat, l2cSelCat(), "v1", "recipient"); r != nil {
		t.Fatalf("a verb missing from the ontology: %v", r)
	}
}

func TestP6xSelReasonsStopAtTheFirstBadBound(t *testing.T) {
	cat := l2cSelCat()
	sg := l2cSelGoal(cat)
	bad := func(id string) any {
		return map[string]any{"bid": id, "sel": map[string]any{"k": "gids", "gids": []any{"nope"}}, "value": map[string]any{"k": "lit", "v": 1.0}}
	}
	sg["bounds"] = []any{bad("b1"), bad("b2")}
	n := 0
	for _, r := range goalSelReasons(sg, l2cSelOnt(), cat) {
		if r == "bad_bound_selector" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("bad_bound_selector x%d", n)
	}
}
