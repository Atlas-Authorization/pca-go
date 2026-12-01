package pca

import "testing"

// The wire limits and the severity order are protocol constants shared with the reference implementation.
func TestApiConstsKillProtocolLimits(t *testing.T) {
	for name, c := range map[string][2]int{
		"BbsMaxMessages":             {BbsMaxMessages, 1024},
		"AbeMaxPolicyNodes":          {AbeMaxPolicyNodes, 1024},
		"ActionMaxImportOps":         {ActionMaxImportOps, 20000},
		"IntentHarmQuadraturePieces": {IntentHarmQuadraturePieces, 1024},
	} {
		if c[0] != c[1] {
			t.Fatalf("%s = %d, want %d", name, c[0], c[1])
		}
	}
	want := map[string]int{"info": 1, "warn": 2, "error": 3}
	if len(PolicyCiSeverityRank) != len(want) {
		t.Fatalf("severities: %v", PolicyCiSeverityRank)
	}
	for k, v := range want {
		if PolicyCiSeverityRank[k] != v {
			t.Fatalf("PolicyCiSeverityRank[%q] = %d, want %d", k, PolicyCiSeverityRank[k], v)
		}
	}
}
