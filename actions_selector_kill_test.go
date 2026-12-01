package pca

import "testing"

func TestSelectorKillMalformedIdListsNeverMatch(t *testing.T) {
	closure := []string{"a", "b"}
	// a non-list `ids` is malformed: an all_of with nothing to check must not vacuously match
	for _, ids := range []any{"a", nil, 3.0, map[string]any{}} {
		if ActionSelectorMatches(map[string]any{"k": "all_of", "ids": ids}, closure) {
			t.Errorf("all_of %v matched", ids)
		}
		if ActionSelectorMatches(map[string]any{"k": "any_of", "ids": ids}, closure) {
			t.Errorf("any_of %v matched", ids)
		}
	}
	if !ActionSelectorMatches(map[string]any{"k": "all_of", "ids": []any{"a", "b"}}, closure) {
		t.Error("a satisfied all_of did not match")
	}
	if ActionSelectorMatches(map[string]any{"k": "all_of", "ids": []any{"a", "c"}}, closure) {
		t.Error("an unsatisfied all_of matched")
	}
}

func TestSelectorKillSignReviewRefusesABadSeed(t *testing.T) {
	if _, err := ActionSignReview(map[string]any{}, []byte{1, 2, 3}); err == nil {
		t.Fatal("a short seed signed a review")
	}
}
