package pca

import (
	"strings"
	"testing"
)

// A seed of the wrong length is refused before any record is looked at.
func TestP7xSignEvolutionBadSeedIsAnError(t *testing.T) {
	out, err := ActionSignEvolution([]any{}, "k", []byte{1, 2, 3})
	if err == nil || out != nil {
		t.Fatalf("want a seed error, got %v, %v", out, err)
	}
}

// A null endpoint prints as "null" and a present one prints as itself.
func TestP7xEvolveKeyShowsNullOnlyForAbsentEndpoints(t *testing.T) {
	r := map[string]any{"verb": "a.b", "from": nil, "to": "TOdigest", "class": "added", "reasons": []any{}}
	k := evolveKey(r)
	if !strings.HasPrefix(k, "a.b|null|TOdigest|added|") {
		t.Fatalf("key %q", k)
	}
	r2 := map[string]any{"verb": "a.b", "from": "FROMdigest", "to": nil, "class": "removed", "reasons": []any{}}
	if k2 := evolveKey(r2); !strings.HasPrefix(k2, "a.b|FROMdigest|null|removed|") {
		t.Fatalf("key %q", k2)
	}
}

// A panic while computing the change is reported as an evolution error, not returned as consistent.
func TestP7xEvolutionErrorReportsPanicAsReason(t *testing.T) {
	got := ActionEvolutionError("ns", nil, []any{map[string]any{"verb": "a.b"}}, []any{}, []any{}, coreRegistry, nil)
	if !strings.HasPrefix(got, "evolution error: ") {
		t.Fatalf("want an evolution error, got %q", got)
	}
}
