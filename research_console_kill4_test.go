package pca

import "testing"

// The agent is the holder of the last hop, and a one-hop chain has one.
func TestP5xEventFromPCActnAgentIsLeafHolder(t *testing.T) {
	p := map[string]any{"cap_chain": []any{map[string]any{"holder": "h1"}}, "action": map[string]any{"verb": "v"}}
	e, err := EventFromPCActn(p, "auto", nil)
	if err != nil || e["agent"] != "h1" {
		t.Fatalf("%v %v", e, err)
	}
}
