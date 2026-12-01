package pca

import "testing"

func TestM4xSchemaItemErrorsPropagate(t *testing.T) {
	schema := map[string]any{"items": map[string]any{"properties": map[string]any{"a": nil}}}
	r, err := SchemaValidate(schema, []any{map[string]any{"a": 1.0}})
	if err == nil || err.Error() != "schema node is null" || r != nil {
		t.Fatalf("a null node under items is an error: %v %v", r, err)
	}
}
