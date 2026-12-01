package pca

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestP3xAnchorEntryOfShapeGuards(t *testing.T) {
	dig := strings.Repeat("A", 43)
	cases := map[string]map[string]any{
		"empty issuer":       {"issuer": "", "version": json.Number("1"), "digest": dig},
		"issuer not string":  {"issuer": 5, "version": json.Number("1"), "digest": dig},
		"digest not string":  {"issuer": "i", "version": json.Number("1"), "digest": 5},
		"version not number": {"issuer": "i", "version": "1", "digest": dig},
	}
	for name, m := range cases {
		if _, ok := anchorEntryOf(m); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if e, ok := anchorEntryOf(map[string]any{"issuer": strings.Repeat("i", 200), "version": json.Number("1"), "digest": dig}); !ok || len(e.Issuer) != 200 {
		t.Fatalf("200-char issuer: %v %v", e, ok)
	}
}
