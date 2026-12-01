package pca

import (
	"math"
	"testing"
)

func TestN5xPcactnActionOfRefusesAnUnhashableParam(t *testing.T) {
	vs := map[string]any{"verb": "v", "reversibility": "reversible", "dims": []any{}}
	o := map[string]any{"verb": "v", "values": map[string]any{"action.params.x": math.NaN()}}
	_, err := ixTry(func() any { return ixPcactnActionOf(vs, o) })
	if err == nil {
		t.Fatal("a non-finite param has no canonical form and must be refused")
	}
}
