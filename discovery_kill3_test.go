package pca

import "testing"

func TestM2xDeriveActionScopesOmitsAbsentProvider(t *testing.T) {
	act := map[string]any{"confirmed": true, "upstream": map[string]any{"scopes_min": []any{"a.b"}}}
	r := DeriveActionScopes(act, nil, nil)
	if r["ok"] != true {
		t.Fatalf("%v", r)
	}
	if _, has := r["provider"]; has {
		t.Fatalf("an absent provider must not appear in the result: %v", r)
	}
}
