package pca

import "testing"

// ActionReviewMessage refuses a body whose final_traits or dismissed has the wrong shape.
func TestP6xActionReviewMessageShapes(t *testing.T) {
	if _, err := ActionReviewMessage(map[string]any{"final_traits": "x", "dismissed": []any{}}); err == nil || err.Error() != "final_traits is not a list of strings" {
		t.Fatalf("final_traits: %v", err)
	}
	if _, err := ActionReviewMessage(map[string]any{"final_traits": []any{}, "dismissed": "x"}); err == nil || err.Error() != "dismissed is not a list" {
		t.Fatalf("dismissed: %v", err)
	}
}
