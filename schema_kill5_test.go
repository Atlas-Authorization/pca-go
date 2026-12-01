package pca

import "testing"

func TestP7xSchemaStringifyBooleans(t *testing.T) {
	if got := schemaStringify(true); got != "true" {
		t.Errorf("true: %q", got)
	}
	if got := schemaStringify(false); got != "false" {
		t.Errorf("false: %q", got)
	}
	if got := schemaStringify([]any{false, true}); got != "[false,true]" {
		t.Errorf("list: %q", got)
	}
}
