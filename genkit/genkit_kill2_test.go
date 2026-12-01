package pcagenkit

import "testing"

func TestToArgsRefusesUnmarshalableInput(t *testing.T) {
	if _, err := toArgs(make(chan int)); err == nil {
		t.Fatal("an unmarshalable input was accepted")
	}
}

func TestToArgsRefusesOverDeepInput(t *testing.T) {
	var v any = "leaf"
	for i := 0; i < 140000; i++ {
		v = []any{v}
	}
	if _, err := toArgs(map[string]any{"k": v}); err == nil {
		t.Fatal("an over-deep input was accepted")
	}
}
