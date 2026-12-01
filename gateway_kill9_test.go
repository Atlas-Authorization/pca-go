package pca

import "testing"

func TestP8xGatewayHeaderPicksFirstSortedKey(t *testing.T) {
	old := gwHeaderKeys
	defer func() { gwHeaderKeys = old }()
	gwHeaderKeys = func(map[string]any) []string { return []string{"x-h", "X-H"} }
	got := GatewayHeader(map[string]any{"x-h": "lower", "X-H": "upper"}, "x-H")
	if got != "upper" {
		t.Fatalf("got %v, want the first key in sorted order", got)
	}
}
