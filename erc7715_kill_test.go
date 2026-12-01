package pca

import "testing"

// SupportsRequest: a request chainId that is not a string is refused even when the chain list holds an empty string.
func TestP6xSupportsRequestChainIdNotString(t *testing.T) {
	supported := map[string]any{"t": map[string]any{"chainIds": []any{""}, "ruleTypes": []any{}}}
	req := map[string]any{"permission": map[string]any{"type": "t"}, "chainId": 5}
	if SupportsRequest(supported, req) {
		t.Fatal("a non-string chainId was supported")
	}
	req["chainId"] = ""
	if !SupportsRequest(supported, req) {
		t.Fatal("control: an empty chainId matching an empty entry must be supported")
	}
}
