package pca

import "testing"

func TestL4PolicyVMModelErrorAndSuccess(t *testing.T) {
	m, err := PolicyVMModel(map[string]any{})
	if err != nil || m == nil {
		t.Fatalf("empty policy: %v %v", m, err)
	}
	m, err = PolicyVMModel(map[string]any{"vetoes": []any{nil}})
	if err == nil || m != nil {
		t.Fatalf("a null veto is a malformed tree, got %v %v", m, err)
	}
}
