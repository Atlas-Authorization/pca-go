package pca

import "testing"

func TestM4xAskModelNonStringReplyIsStringified(t *testing.T) {
	a := ActionModelAdapter{ID: "m4x", Complete: func(map[string]any) (any, error) { return true, nil }}
	entry, _, err := aisAskModel(a, map[string]any{}, Registry{}, "pd", "id")
	if err != nil {
		t.Fatal(err)
	}
	want, err := HashCanonical(map[string]any{"d": aimModelPromptVersion, "out": "true"})
	if err != nil {
		t.Fatal(err)
	}
	if entry["output_digest"] != want {
		t.Fatalf("output_digest %v, want the digest of the text %q", entry["output_digest"], "true")
	}
}
