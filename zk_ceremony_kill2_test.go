package pca

import (
	"strings"
	"testing"
)

func TestN3xZkIsHexChecksFirstCharacter(t *testing.T) {
	if zkIsHex("g0") {
		t.Fatal("a bad first character must be refused")
	}
	if !zkIsHex("0a9f") || zkIsHex("0aG") {
		t.Fatal("hex classification")
	}
}

func TestN3xCircuitProvenanceUnusableKeyErrors(t *testing.T) {
	h := strings.Repeat("c", 64)
	_, err := CircuitProvenance(map[string]any{"circuit": "c", "sourceSha256": h, "r1csSha256": h, "vkey": make(chan int)})
	if err == nil {
		t.Fatal("a key that cannot be canonicalized must be refused")
	}
}
