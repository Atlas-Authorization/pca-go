package pca

import "testing"

func TestN5xWalletSignersRefuseABadSeed(t *testing.T) {
	body := map[string]any{"v": jsNumber(1)}
	if out, err := WalletSignAutonomyRaise(body, make([]byte, 5)); err == nil || out != nil {
		t.Fatalf("a short seed is refused: %v %v", out, err)
	}
	if out, err := WalletSignAnswer(body, make([]byte, 5)); err == nil || out != nil {
		t.Fatalf("a short seed is refused: %v %v", out, err)
	}
}

// pBad (ppm) times the multiplier is capped at one ppm-squared before it prices the loss.
func TestN5xWalletDecideCapsTheScaledProbability(t *testing.T) {
	cfg := g11K4Cfg("", nil) // interruptionCost 5
	cal := map[string]any{"multiplierPpm": jsNumber(2000000), "seen": []any{}}
	act := map[string]any{"currency": "USD", "loss": jsNumber(5), "pBadUpperPpm": jsNumber(1000000)}
	d := WalletDecideEscalation(cfg, cal, act)
	if d["ask"] != false || d["reason"] != "expected_loss_within_interruption_cost" {
		t.Fatalf("a capped probability of 1 times a loss equal to the cost does not exceed it: %v", d)
	}
}
