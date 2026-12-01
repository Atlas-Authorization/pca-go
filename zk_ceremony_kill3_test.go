package pca

import (
	"strings"
	"testing"
)

func TestM4xCircuitProvenanceWithoutCircuitHasNoCircuitMember(t *testing.T) {
	h := strings.Repeat("d", 64)
	out, err := CircuitProvenance(map[string]any{"sourceSha256": h, "r1csSha256": h, "vkey": map[string]any{"k": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out["circuit"]; has {
		t.Fatalf("an absent circuit stays absent: %v", out)
	}
	with, err := CircuitProvenance(map[string]any{"circuit": "c1", "sourceSha256": h, "r1csSha256": h, "vkey": map[string]any{"k": "v"}})
	if err != nil || with["circuit"] != "c1" {
		t.Fatalf("a given circuit is kept: %v %v", with, err)
	}
}
