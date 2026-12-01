package pca

import (
	"reflect"
	"testing"
)

func TestN5xNLCatalogLaterDefinitionReplacesInPlace(t *testing.T) {
	first := BuiltinActions[0]
	over := first
	over.BlastRadius = 0.123
	c := NewIntentNLCatalog([]CatalogAction{over, {Verb: "n5x.fresh", Connector: "n5x", Action: "fresh"}, {Verb: "n5x.fresh", Connector: "n5x", Action: "fresh", BlastRadius: 0.5}})
	if len(c.specs) != len(BuiltinActions)+1 {
		t.Fatalf("%d specs, want %d", len(c.specs), len(BuiltinActions)+1)
	}
	if c.specs[0].Verb != first.Verb || c.specs[0].BlastRadius != 0.123 {
		t.Fatalf("the later definition replaces the built-in one in place: %+v", c.specs[0])
	}
	last := c.specs[len(c.specs)-1]
	if last.Verb != "n5x.fresh" || last.BlastRadius != 0.5 {
		t.Fatalf("the last definition of a new verb wins and the catalog is complete: %+v", last)
	}
}

func TestN5xNLNilCatalogIsTheBuiltinOne(t *testing.T) {
	def := NewIntentNLCatalog(nil)
	if got, want := IntentNLPrompt("do it", nil), IntentNLPrompt("do it", def); got != want {
		t.Fatalf("prompt differs:\n%s\n%s", got, want)
	}
	raw := `{"permissions":{"gmail":["send"]},"limits":{}}`
	if got, want := IntentParseNLPolicy(raw, nil), IntentParseNLPolicy(raw, def); !reflect.DeepEqual(got, want) {
		t.Fatalf("parse differs: %v vs %v", got, want)
	}
}

func TestN5xNLParseSkipsNonStringActionsAndKeepsUnknownVerbsOut(t *testing.T) {
	got := IntentParseNLPolicy(`{"permissions":{"gmail":[5,"send","nosuchthing"]}}`, nil)
	unk, _ := got["unknownVerbs"].([]any)
	if len(unk) != 1 || unk[0] != "gmail.nosuchthing" {
		t.Fatalf("unknownVerbs %v", unk)
	}
	perms, _ := got["permissions"].(map[string]any)
	g, _ := perms["gmail"].([]any)
	if len(g) != 1 || g[0] != "send" {
		t.Fatalf("permissions %v", perms)
	}
}
