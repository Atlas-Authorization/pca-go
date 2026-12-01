package pca

import (
	"errors"
	"testing"
)

func TestP3xImportAndSuggestSurfacesErrors(t *testing.T) {
	src := map[string]any{"tools": []any{map[string]any{"name": "search_docs", "description": "Search."}}}
	var ce *CodedError
	r, err := ActionImportAndSuggest("nope", src, nil, ActionSuggestOptions{})
	if r != nil || !errors.As(err, &ce) || ce.Code != "bad_kind" {
		t.Fatalf("unknown kind: %v %v", r, err)
	}
	r, err = ActionImportAndSuggest("mcp", src, map[string]any{"ns": "api"}, ActionSuggestOptions{Rules: "not an object"})
	if r != nil || err == nil {
		t.Fatalf("bad rules after a good import: %v %v", r, err)
	}
	r, err = ActionImportAndSuggest("mcp", src, map[string]any{"ns": "api"}, ActionSuggestOptions{})
	if err != nil || r == nil {
		t.Fatalf("a good import and default rules: %v %v", r, err)
	}
}
