package pca

import "testing"

func TestP1xWalletPriorAdmittedPpmDropsAPriorMixFromTheBaseOptions(t *testing.T) {
	omega := ixk3Omega(ixk3Verb("v", 1, ixk3Dim("x", 2)))
	prior, err := NewWalletPopulationPrior(map[string]any{}, 0.5)
	if err != nil {
		t.Fatal(err)
	}
	// the prior-less replay has no weight hook, so a priorMix left in the base options would refuse it
	got, err := WalletPriorAdmittedPpm(omega, map[string]any{"priorMix": map[string]any{"beta": 0.5}}, nil, prior)
	if err != nil || got != 0 {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestP1xWalletPriorAdmittedPpmReportsThePriorLessReplayErrorFirst(t *testing.T) {
	omega := ixk3Omega(ixk3Verb("v", 1, ixk3Dim("x", 2)))
	obs := []map[string]any{{"verb": "v", "values": map[string]any{"x": "v0"}, "y": 0.0, "source": "elicitation",
		"region": map[string]any{"verb": "w"}}}
	// beta 1.5 would also fail, but the observation fails the prior-less replay first
	_, err := WalletPriorAdmittedPpm(omega, map[string]any{}, obs, &WalletPopulationPrior{Beta: 1.5})
	if err == nil || err.Error() == "pca-intent: priorMix.beta must be in [0, 1)" {
		t.Fatalf("got %v", err)
	}
}
