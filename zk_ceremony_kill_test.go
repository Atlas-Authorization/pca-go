package pca

import (
	"strings"
	"testing"
)

func TestZkCeremonyKillStringOfUndefined(t *testing.T) {
	if got := zkString(zkUndefined); got != "undefined" {
		t.Errorf("%q", got)
	}
	if got := zkProp("not an object", "x"); got != zkUndefined {
		t.Errorf("a prop of a non-object: %v", got)
	}
}

func TestZkCeremonyKillProvenanceNeedsArguments(t *testing.T) {
	if _, err := CircuitProvenance(nil); err == nil || err.Error() != "circuitProvenance: arguments are required" {
		t.Errorf("nil args: %v", err)
	}
}

func TestZkCeremonyKillCheckProvenanceRefusesAnUnusableKey(t *testing.T) {
	h := strings.Repeat("a", 64)
	prov := map[string]any{"circuit": "c", "sourceSha256": h, "r1csSha256": h, "vkId": "x"}
	expect := map[string]any{"circuit": "c", "sourceSha256": h, "vkey": make(chan int)}
	if why, err := CheckCircuitProvenance(prov, expect); err == nil {
		t.Errorf("an unusable key gave a verdict %q", why)
	}
}

func TestZkCeremonyKillMinimumContributionsNeverBelowTwo(t *testing.T) {
	h := strings.Repeat("b", 64)
	tr := map[string]any{"version": jsNumber(1), "circuit": "c", "curve": "bn128", "r1csSha256": h, "ptauSha256": h, "initZkeySha256": h,
		"minContributions": jsNumber(1), "contributions": []any{map[string]any{"index": jsNumber(0)}}}
	if got := CheckTranscript(tr, map[string]any{"minContributions": 1.0}); got != "fewer than 2 contributions" {
		t.Errorf("%q", got)
	}
}
