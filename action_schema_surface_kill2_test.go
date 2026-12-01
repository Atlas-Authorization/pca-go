package pca

import (
	"strings"
	"testing"
)

// A kid is at most 128 characters; a missing site key is an error, not a crash.
func TestP8xActionSchemaKeyOfBounds(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ActionSchemaKeyOf(strings.Repeat("k", 128), kp, nil); err != nil {
		t.Fatalf("128 characters: %v", err)
	}
	if _, err := ActionSchemaKeyOf(strings.Repeat("k", 129), kp, nil); err == nil {
		t.Fatal("129 characters must be refused")
	}
	e, err := ActionSchemaKeyOf("kid", nil, nil)
	if err == nil || e != nil || err.Error() != "actionSchemaKeyOf: a key is required" {
		t.Fatalf("nil key: %v %v", e, err)
	}
}

// A body property whose description cannot be sliced fails the draft, like a parameter's does.
func TestP8xDraftRefusesABodyPropertyDescriptionThatCannotBeSliced(t *testing.T) {
	body := map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
		"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string", "description": true}}}}}}
	op := map[string]any{"operationId": "op1", "requestBody": body}
	res, err := DraftSchemaFromOpenApi(map[string]any{"paths": map[string]any{"/a": map[string]any{"post": op}}}, map[string]any{})
	if err == nil || res != nil {
		t.Fatalf("a truthy non-string description must fail: %v %v", res, err)
	}
}

// Only the site members that were given land in the drafted schema.
func TestP8xDraftSchemaCarriesOnlyGivenSiteMembers(t *testing.T) {
	op := map[string]any{"operationId": "op1"}
	res, err := DraftSchemaFromOpenApi(map[string]any{"paths": map[string]any{"/a": map[string]any{"get": op}}}, map[string]any{"site": "s"})
	if err != nil {
		t.Fatal(err)
	}
	schema := res["schema"].(map[string]any)
	if schema["site"] != "s" {
		t.Fatalf("site: %v", schema)
	}
	for _, k := range []string{"aud", "version"} {
		if _, has := schema[k]; has {
			t.Fatalf("%s must be absent: %v", k, schema)
		}
	}
}
