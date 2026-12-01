package pca

import "testing"

func TestKill2DefineActionRequiresConnectorAndAction(t *testing.T) {
	for _, s := range []CatalogAction{
		{Action: "x", Reversibility: "reversible"},
		{Connector: "c", Reversibility: "reversible"},
		{Reversibility: "reversible"},
	} {
		if _, err := DefineAction(s); err == nil || err.Error() != "defineAction: connector and action are required" {
			t.Fatalf("%+v: %v", s, err)
		}
	}
}
