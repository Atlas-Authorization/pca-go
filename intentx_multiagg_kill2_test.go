package pca

import (
	"strings"
	"testing"
)

func TestN2zOmegaKeyRefusesAnUnreadableOmega(t *testing.T) {
	key, err := IntentOmegaKey(map[string]any{"verbs": []any{map[string]any{"verb": "v"}}})
	if err == nil || key != "" || !strings.Contains(err.Error(), "not a number") {
		t.Fatalf("got %q %v", key, err)
	}
}
