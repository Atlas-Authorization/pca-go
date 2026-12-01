package pca

import (
	"math"
	"testing"
)

func TestL4dMeshProofSizeRefusesAnExpansionPastTheNestingLimit(t *testing.T) {
	// A revocation leaf at the deepest allowed level of the proof sits one level deeper once a hop is expanded.
	leaf := any([]any{})
	for i := 1; i < MaxJSONDepth-2; i++ {
		leaf = []any{leaf}
	}
	hop := map[string]any{"head": float64(0), "revocation": map[string]any{
		"cap":        map[string]any{"size": float64(1), "lo": float64(0)},
		"issuer_key": map[string]any{"size": float64(1)},
	}}
	proof := map[string]any{"chain": []any{}, "action": map[string]any{}, "action_sig": "s",
		"heads": []any{map[string]any{}}, "rev_leaves": []any{leaf}, "hops": []any{hop}}
	if _, err := MeshProofSize(proof); err == nil || err.Error() != "meshProofSize: not a mesh proof" {
		t.Fatalf("got %v", err)
	}
	proof["rev_leaves"] = []any{[]any{}}
	if _, err := MeshProofSize(proof); err != nil {
		t.Fatalf("a shallow leaf expands fine: %v", err)
	}
}

func TestL4dTranslateRefusesATipThatCannotBeHashed(t *testing.T) {
	principal, bridge := killFixKey("l4d-principal"), killFixKey("l4d-bridge")
	root, err := MintRoot(principal, killFixKey("l4d-holder").Public, []any{}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// an unsigned extra member does not break the chain, but the tip's content hash covers it
	root["x"] = math.NaN()
	_, err = TranslateCapability([]any{root}, TranslateArgs{FromGuardian: "a", ToGuardian: "b", Bridge: bridge, IssuedAt: 1})
	if err == nil || err.Error() != "canonicalize: non-finite number" {
		t.Fatalf("got %v", err)
	}
}
