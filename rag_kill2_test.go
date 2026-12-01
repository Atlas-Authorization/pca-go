package pca

import "testing"

func TestN2xRagCompilePolicyDefaultsDeniesToEmptyList(t *testing.T) {
	c, err := RagCompilePolicy(map[string]any{"predicates": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	d, ok := c["denies"].([]any)
	if !ok || d == nil || len(d) != 0 {
		t.Fatalf("denies must be an empty, non-nil list: %#v", c["denies"])
	}
}

func TestN2xRagEvaluatorErrorFailsClosedWithItsReason(t *testing.T) {
	pol := map[string]any{"incomplete": false, "predicates": []any{}, "denies": nil}
	docs := []any{map[string]any{"id": "d", "acl": map[string]any{"relation": "can_view", "object": "document:d"}}}
	out, rec, err := RagFilterDocuments(map[string]any{"id": "user:a"}, docs, pol, nil)
	if err != nil || len(out) != 0 {
		t.Fatalf("%v %v", out, err)
	}
	ds := rec["decisions"].([]any)
	if r := ds[0].(map[string]any)["reason"]; r != "evaluator error (fail closed)" {
		t.Fatalf("reason: %v", r)
	}
}

func TestN2xRagDefaultAclReaderRefusesNullDocument(t *testing.T) {
	opts := &RagFilterOptions{GetID: func(any, int) (any, error) { return "x", nil }}
	_, rec, err := RagFilterDocuments(map[string]any{"id": "user:a"}, []any{nil}, []any{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	ds := rec["decisions"].([]any)
	if r := ds[0].(map[string]any)["reason"]; r != "unreadable document metadata (fail closed)" {
		t.Fatalf("reason: %v", r)
	}
}
