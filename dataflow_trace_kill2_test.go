package pca

import "testing"

func TestN3xInvariantUnsupportedLineRefusedUnlessDropped(t *testing.T) {
	text := "raise \"no\" if:\n(x: ToolCall) -> (y: ToolCall)\nx is tool:a\nnot a tool line"
	_, err := ParseInvariantRule("r1", text, InvariantOptions{Horizon: "1h"})
	var ce *CodedError
	if err == nil {
		t.Fatal("an unsupported line must be refused")
	}
	_ = ce
	imp, err := ParseInvariantRule("r1", text, InvariantOptions{Horizon: "1h", DropUnsupported: true})
	if err != nil || len(imp.Dropped) != 1 || imp.Dropped[0] != "not a tool line" {
		t.Fatalf("%v %v", imp, err)
	}
}
