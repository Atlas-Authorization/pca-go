package pca

import (
	"math"
	"testing"
)

// A null option is no option: the defaults for max amount, currency and exponent stay.
func TestN4xCatalogSpecNullOptionsKeepDefaults(t *testing.T) {
	spec := map[string]any{"connector": "c", "action": "pay", "verb": "c.pay", "reversibility": "irreversible", "blastRadius": 0.0, "amountField": "amt"}
	plain := ActionFromCatalogSpec(spec, map[string]any{})
	nulls := ActionFromCatalogSpec(spec, map[string]any{"maxAmount": nil, "ccy": nil, "exp": nil})
	pp, _ := plain["params"].(map[string]any)
	np, _ := nulls["params"].(map[string]any)
	pa, _ := pp["amt"].(map[string]any)
	na, _ := np["amt"].(map[string]any)
	if pa == nil || na == nil {
		t.Fatalf("no amount param: %v %v", plain, nulls)
	}
	if na["max"] == nil || na["max"] != pa["max"] {
		t.Fatalf("max: %v vs %v", na["max"], pa["max"])
	}
	nu, _ := na["unit"].(map[string]any)
	if nu["ccy"] != "USD" || nu["exp"] != jsNumber(2) {
		t.Fatalf("unit: %v", nu)
	}
}

// A blast that is not a finite number counts as 1.
func TestN4xBlastOfNonFiniteIsOne(t *testing.T) {
	for _, x := range []any{math.NaN(), nil, "abc"} {
		out := ActionBlastOfFloat(x)
		if out["ppm"] != jsNumber(1000000) || out["radius"] != "global" {
			t.Fatalf("%v: %v", x, out)
		}
	}
}
