package pca

import (
	"strings"
	"testing"
)

// A def naming a trait the registry does not know is an error of the provenance info, not an empty answer.
func TestM3xActionProvenanceInfoOfUnknownTraitIsAnError(t *testing.T) {
	d := l7yDef("svc.op", map[string]any{}, map[string]any{"traits": []any{"no.such.trait"}})
	out, err := ActionProvenanceInfoOf(d, coreRegistry, nil)
	if err == nil || out != nil || !strings.Contains(err.Error(), "unknown trait") {
		t.Fatalf("%v %v", out, err)
	}
}
