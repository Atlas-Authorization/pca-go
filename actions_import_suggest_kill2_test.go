package pca

import (
	"fmt"
	"testing"
)

func l4cFacts(bindings map[string]any) map[string]any {
	return ActionSuggestFactsOf(map[string]any{"verb": "svc.x", "title": "T", "params": map[string]any{}, "bindings": bindings})
}

func TestL4cGrpcBindingIsALocation(t *testing.T) {
	f := l4cFacts(map[string]any{"grpc": map[string]any{"service": "Pay", "method": "Charge"}})
	if fmt.Sprint(f["locs"]) != "[Pay/Charge]" {
		t.Fatalf("locs %v", f["locs"])
	}
}

func TestL4cAsyncapiBindingFeedsLocsAndTokens(t *testing.T) {
	f := l4cFacts(map[string]any{"asyncapi": map[string]any{"op": "publish", "channel": "orders"}})
	if fmt.Sprint(f["locs"]) != "[orders]" {
		t.Fatalf("locs %v", f["locs"])
	}
	if fmt.Sprint(f["methods"]) != "[PUBLISH]" {
		t.Fatalf("methods %v", f["methods"])
	}
	want := ActionSuggestStem("orders")
	found := false
	for _, x := range f["tokens"].([]any) {
		if x == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("tokens %v lack %q", f["tokens"], want)
	}
}
