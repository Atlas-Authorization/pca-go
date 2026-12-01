package pca

import "testing"

// ParseJSONLastWins starts at depth 1: MaxLenientDepth nested containers parse, one more is refused.
func TestN4xLastWinsDepthBoundary(t *testing.T) {
	if _, err := ParseJSONLastWins([]byte(baseDeepBalanced(MaxLenientDepth))); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	if _, err := ParseJSONLastWins([]byte(baseDeepBalanced(MaxLenientDepth + 1))); err == nil {
		t.Fatal("one past the cap must be refused")
	}
}
