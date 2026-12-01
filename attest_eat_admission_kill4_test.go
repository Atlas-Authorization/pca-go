package pca

import (
	"strings"
	"testing"
)

// A named slot selects that slot's measurement, not the default image one.
func TestP6xEatRuntimeDigestNamedSlot(t *testing.T) {
	boot := strings.Repeat("a", 64)
	img := strings.Repeat("b", 64)
	v := map[string]any{"ok": true, "claims": map[string]any{"measurements": []any{
		map[string]any{"type": "image", "value": img}, map[string]any{"type": "boot", "value": boot}}}}
	r, err := EatRuntimeDigestFromEat(v, "boot", "")
	if err != nil || r == nil || r["digest"] != boot || r["alg"] != "sha256" {
		t.Fatalf("%v %v", r, err)
	}
	r, err = EatRuntimeDigestFromEat(v, "", "")
	if err != nil || r == nil || r["digest"] != img {
		t.Fatalf("default slot: %v %v", r, err)
	}
}
