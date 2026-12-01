package pca

import "testing"

// A rule whose path_re cannot compile is an error of the suggestion step, never a silently unsuggested def.
func TestM3xActionSuggestDefsPropagatesARuleError(t *testing.T) {
	rules := map[string]any{"v": jsNumber(1), "kind": "suggest-rules", "version": jsNumber(1),
		"rules": []any{map[string]any{"id": "r1", "match": map[string]any{"path_re": "("}, "adds": []any{"pca.destructive"}}}}
	out, errs, err := ActionSuggestDefs([]map[string]any{aspkDef()}, ActionSuggestOptions{Rules: rules})
	if err == nil || out != nil || errs != nil {
		t.Fatalf("got %v %v %v", out, errs, err)
	}
}
