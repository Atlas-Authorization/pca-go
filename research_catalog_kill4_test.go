package pca

import (
	"math"
	"testing"
)

func TestP5xCatalogRiskOmitsNonFiniteTaint(t *testing.T) {
	c := NewCatalog([]CatalogAction{{Connector: "c", Action: "a", Verb: "c.a", Reversibility: "reversible", BlastRadius: 0.5}})
	for name, x := range map[string]float64{"nan": math.NaN(), "+inf": math.Inf(1), "-inf": math.Inf(-1)} {
		x := x
		if _, has := CatalogRisk("c.a", nil, nil, c, &x)["taint"]; has {
			t.Errorf("%s taint must be left out", name)
		}
	}
	x := 0.25
	if _, has := CatalogRisk("c.a", nil, nil, c, &x)["taint"]; !has {
		t.Error("a finite taint is kept")
	}
}
