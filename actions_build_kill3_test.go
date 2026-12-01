package pca

import (
	"strings"
	"testing"
)

// The MCP annotations are derived over the core registry: a def that names a trait only a custom registry knows builds through the
// custom registry everywhere else, so the annotation step is where the unknown trait surfaces, and it must fail the build.
func TestL4BuildFailsWhenTheMcpAnnotationsCannotBeDerived(t *testing.T) {
	reg := Registry{}
	for k, v := range coreRegistry {
		reg[k] = v
	}
	reg["x.custom"] = TraitDef{ID: "x.custom", Floor: Profile{Rev: "reversible"}, Card: "does a custom thing"}
	d := l4Def()
	d["traits"] = []any{"x.custom"}
	d["bindings"] = map[string]any{"mcp": map[string]any{"tool": "tool_one"}}
	_, err := ActionBuildArtifacts([]any{d}, map[string]any{}, reg, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown trait 'x.custom'") {
		t.Fatalf("got %v", err)
	}
}
