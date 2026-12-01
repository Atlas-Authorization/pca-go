package pca

import "testing"

// Two ranges unbounded below tie on lo (-Inf - -Inf is NaN), so the inclusive-lo flag orders them: the inclusive one leads the merge.
func TestLane1ResidualMergeUnboundedBelowTieOrdersByInclusiveLo(t *testing.T) {
	out := anlMergeRanges([]map[string]any{{"hi": 1.0}, {"hi": 5.0, "loInclusive": true}})
	if len(out) != 1 || out[0]["hi"] != 5.0 || out[0]["loInclusive"] != true {
		t.Fatalf("inclusive unbounded range leads: %v", out)
	}
}
