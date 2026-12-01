package pca

import "testing"

// "value" sorts strictly after "values" (rank 13 vs 12). Repeated so a tie-broken order (map iteration) cannot pass by luck.
func TestM5xMultiaggKeyOrderValueAfterValues(t *testing.T) {
	for i := 0; i < 200; i++ {
		got := ixMaOrdered(map[string]any{"value": 2.0, "values": 1.0})
		if got != `{"values":1,"value":2}` {
			t.Fatalf("iteration %d: %s", i, got)
		}
	}
}
