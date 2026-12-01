package pca

import "testing"

func TestM2xLiftGrantReadsAnObjectChainMemberZero(t *testing.T) {
	got, err := tkLiftGrant(map[string]any{"cap_chain": map[string]any{"0": "g0"}})
	if err != nil || got != "g0" {
		t.Fatalf("%v %v", got, err)
	}
}
