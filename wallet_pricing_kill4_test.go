package pca

import (
	"bytes"
	"testing"
)

func p1xPricingConfig(t *testing.T, seed []byte, over map[string]any) map[string]any {
	t.Helper()
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"v": jsNumber(1), "principal": kp.Public, "currency": "USD", "interruptionCost": jsNumber(100),
		"maxInterruptionCost": jsNumber(100), "hardCeilingLoss": jsNumber(1000), "epoch": jsNumber(1), "tightenStepPpm": jsNumber(1000)}
	for k, v := range over {
		body[k] = v
	}
	out, err := WalletSignPricingConfig(body, seed)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestP1xPricingConfigCostMayEqualItsMax(t *testing.T) {
	seed := bytes.Repeat([]byte{9}, 32)
	if e := WalletPricingConfigError(p1xPricingConfig(t, seed, nil)); e != "" {
		t.Fatalf("a cost equal to its max is allowed: %q", e)
	}
	if e := WalletPricingConfigError(p1xPricingConfig(t, seed, map[string]any{"interruptionCost": jsNumber(101)})); e != "config_cost_above_max" {
		t.Fatalf("a cost above its max is refused: %q", e)
	}
}

func TestP1xWalletAnswerOKRefusesEachMissingPart(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(over map[string]any) any {
		body := map[string]any{"v": jsNumber(1), "principal": kp.Public, "nonce": "abcdefgh", "action_digest": "d", "answer": "approve"}
		for k, v := range over {
			if v == nil {
				delete(body, k)
			} else {
				body[k] = v
			}
		}
		out, err := WalletSignAnswer(body, seed)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if !walletAnswerOK(signed(nil), kp.Public) || !walletAnswerOK(signed(map[string]any{"answer": "deny"}), kp.Public) {
		t.Fatal("approve and deny are both well-formed answers")
	}
	if walletAnswerOK(signed(map[string]any{"action_digest": nil}), kp.Public) {
		t.Fatal("an answer without an action digest is refused even if signed")
	}
	if walletAnswerOK(signed(map[string]any{"answer": "maybe"}), kp.Public) {
		t.Fatal("an answer other than approve or deny is refused even if signed")
	}
	if walletAnswerOK(signed(map[string]any{"nonce": nil}), kp.Public) {
		t.Fatal("an answer without a nonce is refused even if signed")
	}
	if walletAnswerOK("not an object", kp.Public) {
		t.Fatal("a non-object is refused")
	}
}

func TestP1xUpdateCalibrationNeedsASeenList(t *testing.T) {
	seed := bytes.Repeat([]byte{9}, 32)
	cfg := p1xPricingConfig(t, seed, nil)
	if e := WalletPricingConfigError(cfg); e != "" {
		t.Fatalf("precondition: the config must verify: %q", e)
	}
	_, err := WalletUpdateCalibration(cfg, map[string]any{"multiplierPpm": wN(WalletPPM)}, nil, nil)
	if err == nil || err.Error() != "calibration: seen is not iterable" {
		t.Fatalf("got %v", err)
	}
}
