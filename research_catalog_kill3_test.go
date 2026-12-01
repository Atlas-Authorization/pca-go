package pca

import (
	"math"
	"reflect"
	"testing"
)

// research_catalog.go DefineAction: the reversibility class, the blast radius range and the filled-in verb.
func TestN1yDefineActionValidation(t *testing.T) {
	base := CatalogAction{Connector: "c", Action: "a", Reversibility: "reversible", BlastRadius: 0.5}
	for _, rev := range catalogReversibilityOrder {
		s := base
		s.Reversibility = rev
		if _, err := DefineAction(s); err != nil {
			t.Fatalf("%s: %v", rev, err)
		}
	}
	bad := base
	bad.Reversibility = "weird"
	if _, err := DefineAction(bad); err == nil || err.Error() != "defineAction: bad reversibility 'weird'" {
		t.Fatalf("bad reversibility: %v", err)
	}
	for _, br := range []float64{0, 0.25, 1} {
		s := base
		s.BlastRadius = br
		if _, err := DefineAction(s); err != nil {
			t.Fatalf("blast %v: %v", br, err)
		}
	}
	for _, br := range []float64{-0.01, 1.01, math.NaN(), math.Inf(1)} {
		s := base
		s.BlastRadius = br
		if _, err := DefineAction(s); err == nil || err.Error() != "defineAction: blastRadius must be in [0,1]" {
			t.Fatalf("blast %v: %v", br, err)
		}
	}
	got, err := DefineAction(base)
	if err != nil || got.Verb != "c.a" {
		t.Fatalf("verb filled: %+v %v", got, err)
	}
	keep := base
	keep.Verb = "custom.verb"
	if got, err := DefineAction(keep); err != nil || got.Verb != "custom.verb" {
		t.Fatalf("verb kept: %+v %v", got, err)
	}
}

// research_catalog.go DefineActionValue: null and a non-object are refused with different messages.
func TestN1yDefineActionValueNonObjects(t *testing.T) {
	if _, err := DefineActionValue(nil); err == nil || err.Error() != "Cannot read properties of null (reading 'connector')" {
		t.Fatalf("null: %v", err)
	}
	if _, err := DefineActionValue(5.0); err == nil || err.Error() != "defineAction: connector and action are required" {
		t.Fatalf("number: %v", err)
	}
}

// research_catalog.go AssertCatalogPinned: a catalog that cannot be hashed is an error, whatever the expected digest.
func TestN1yAssertCatalogPinnedUnhashable(t *testing.T) {
	c := NewCatalog([]CatalogAction{{Connector: "c", Action: "a", Verb: "c.a", Reversibility: "reversible", Description: "\xed\xa0\x80"}})
	if err := AssertCatalogPinned(c, ""); err == nil || err.Error() == "catalog does not match the pinned digest" {
		t.Fatalf("%v", err)
	}
}

// research_catalog.go CatalogRisk: a class with no score prices reversibility at 0, not at a NaN.
func TestN1yCatalogRiskUnknownClass(t *testing.T) {
	c := NewCatalog([]CatalogAction{{Connector: "c", Action: "a", Verb: "c.a", Reversibility: "weird", BlastRadius: 0.5}})
	out := CatalogRisk("c.a", nil, nil, c, nil)
	if !reflect.DeepEqual(out["reversibility"], rsN(0)) {
		t.Fatalf("%v", out["reversibility"])
	}
}
