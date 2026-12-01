package pca

import "testing"

// A null coordinate surfaces as an error, not as an empty refusal.
func TestK2xWalletRenderCardCoordErrorPropagates(t *testing.T) {
	inp := n8xInput("https://shop.example", "Shop")
	inp["coords"].(map[string]any)["amount"] = nil
	res, err := WalletRenderCard(n8xOmega(), inp, nil)
	if err == nil || res != nil || err.Error() != "Cannot read properties of null" {
		t.Fatalf("%v %v", res, err)
	}
}

// A caller-supplied catalog describes the action, not the built-in one.
func TestK2xWalletRenderCardUsesGivenCatalog(t *testing.T) {
	cat := NewCatalog([]CatalogAction{{Verb: "pay", Description: "Wire the funds."}})
	res, err := WalletRenderCard(n8xOmega(), n8xInput("https://shop.example", "Shop"), cat)
	if err != nil || res["ok"] != true {
		t.Fatalf("%v %v", res, err)
	}
	card, _ := res["card"].(map[string]any)
	s, _ := card["sentence"].(string)
	if len(s) < 20 || s[:20] != "Allow wire the funds" {
		t.Fatalf("sentence: %q", s)
	}
}
