package pca

import "testing"

func TestK4xCelIdentifiersMayUseEveryLetterBoundary(t *testing.T) {
	for _, src := range []string{"A", "Z", "a", "z", "_", "A && Z && a && z && _x"} {
		if r := ParseCel(src); r["ok"] != true {
			t.Errorf("%q: %v", src, r)
		}
	}
}
