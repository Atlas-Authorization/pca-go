package pca

import "testing"

func TestP1xWalletPriorAdmittedPpmReportsAMalformedOmega(t *testing.T) {
	_, err := WalletPriorAdmittedPpm(nil, nil, nil, nil)
	if err == nil || err.Error() != "wallet omega: malformed outcome space" {
		t.Fatalf("got %v", err)
	}
}

func TestP1xWalletPriorAdmittedPpmReportsAnInvalidPriorMix(t *testing.T) {
	omega := ixk3Omega(ixk3Verb("v", 1, ixk3Dim("x", 2)))
	// the prior-less replay is fine; only the replay that mixes the prior in rejects beta = 1.5
	_, err := WalletPriorAdmittedPpm(omega, map[string]any{}, nil, &WalletPopulationPrior{Beta: 1.5})
	if err == nil || err.Error() != "pca-intent: priorMix.beta must be in [0, 1)" {
		t.Fatalf("got %v", err)
	}
}
