package pca

import "testing"

func TestP6xNLParseDropsTextAfterAnObjectThatStartsTheReply(t *testing.T) {
	got := IntentParseNLPolicy(`{"permissions":{"gmail":["send"]}} that is all`, nil)
	perms, _ := got["permissions"].(map[string]any)
	g, _ := perms["gmail"].([]any)
	if len(g) != 1 || g[0] != "send" {
		t.Fatalf("trailing prose after the object is cut: %v", got)
	}
}

func TestP6xNLParseKeepsTheActionWhenTheConnectorKeyIsNotTheSpecConnector(t *testing.T) {
	c := NewIntentNLCatalog([]CatalogAction{{Connector: "ab", Action: "cd.ef", Verb: "ab.cd.ef", Reversibility: "reversible"}})
	got := IntentParseNLPolicy(`{"permissions":{"ab.cd":["ef"]}}`, c)
	perms, _ := got["permissions"].(map[string]any)
	g, _ := perms["ab.cd"].([]any)
	if len(g) != 1 || g[0] != "ef" {
		t.Fatalf("the granted action keeps the name the model used: %v", got)
	}
}
