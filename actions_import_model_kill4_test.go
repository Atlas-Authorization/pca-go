package pca

import (
	"strings"
	"testing"
)

func TestP7xModelBuildRequestSortsParametersInUTF16Order(t *testing.T) {
	d := map[string]any{"verb": "v", "params": map[string]any{
		"～":     map[string]any{"type": "string"},
		"\U00010000": map[string]any{"type": "string"},
	}}
	user := ActionModelBuildRequest(d, Registry{})["user"].(string)
	if !strings.Contains(user, "Parameters: \U00010000: string; ～: string") {
		t.Fatalf("a supplementary character sorts before U+FF5E in UTF-16 order: %q", user)
	}
}

func TestP7xModelConfigUnknownProvider(t *testing.T) {
	cfg, err := ActionModelConfigFromEnv(map[string]any{"ATLAS_PCA_SUGGEST_MODEL": "m1"}, map[string]any{"provider": "bogus"})
	ce, _ := err.(*CodedError)
	if cfg != nil || ce == nil || ce.Code != "bad_model_config" || !strings.HasPrefix(ce.Msg, "unknown provider (one of ") {
		t.Fatalf("%v %v", cfg, err)
	}
}
