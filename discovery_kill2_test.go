package pca

import "testing"

func TestN2xDeriveActionScopesOmitsAbsentDefDigest(t *testing.T) {
	r := DeriveActionScopes(map[string]any{"confirmed": true,
		"upstream": map[string]any{"scopes_min": []any{"a"}}}, nil, nil)
	if r["ok"] != true {
		t.Fatalf("%v", r)
	}
	if _, has := r["def_digest"]; has {
		t.Fatalf("an action without def_digest yields none: %v", r)
	}
}
