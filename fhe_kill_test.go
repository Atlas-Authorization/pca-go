package pca

import "testing"

func TestFheConstants(t *testing.T) {
	bits, bound := FhePlainModulusBits, FheSignedBound
	if bits != 30 || bound != 536846336 {
		t.Fatalf("bits %d bound %d", bits, bound)
	}
}

func fheKillCore(alpha, kappa float64) map[string]any {
	return map[string]any{"kappa": kappa, "weights": map[string]any{"alpha": alpha, "beta": 0.0, "gamma": 0.0, "delta": 0.0, "epsilon": 0.0, "zeta": 0.0}}
}

func TestFheRiskPolicyOverflowGuard(t *testing.T) {
	// the plain weights alone (sum 600000, times scale 1000) pass the signed bound while the kappa-weighted ones stay small
	if _, err := FheRiskPolicy(fheKillCore(600, 0.001), 0.0, 1000); err == nil {
		t.Fatal("a summed weight scaled past the signed bound must be refused")
	}
	if _, err := FheRiskPolicy(fheKillCore(1, 1), 0.0, 1000); err != nil {
		t.Fatalf("small policy: %v", err)
	}
	// budget scaled to exactly the bound is refused, one below is allowed
	if _, err := FheRiskPolicy(fheKillCore(0, 1), 536.846336, 1000); err == nil {
		t.Fatal("a budget scaled to exactly the signed bound must be refused")
	}
	if _, err := FheRiskPolicy(fheKillCore(0, 1), 536.846335, 1000); err != nil {
		t.Fatalf("one below the bound: %v", err)
	}
}
