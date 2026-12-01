package pca

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestWalletChannelK8xAdmissionFailsWithTheNoiseState(t *testing.T) {
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Fatigue = kwcBadFatigue() })
	if _, err := c.Admission(); err == nil {
		t.Fatal("a refused noise state refuses the admission policy")
	}
}

func TestWalletChannelK8xNewIDUsesTheWholeAlphabet(t *testing.T) {
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Rand = func() (float64, error) { return 0.999, nil } })
	id, err := c.newID()
	if err != nil || id != "q_"+strings.Repeat(string(walletB64uAlphabet[63]), 10) {
		t.Fatalf("%q %v", id, err)
	}
	boom := errors.New("no entropy")
	c, _ = kwcChannel(t, func(o *WalletChannelOptions) { o.Rand = func() (float64, error) { return 0, boom } })
	if id, err := c.newID(); err != boom || id != "" {
		t.Fatalf("%q %v", id, err)
	}
}

func TestWalletChannelK8xPrefixProvenanceCountsAsUnknown(t *testing.T) {
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		j := kwcOmegaJSON(true)
		dims := j["verbs"].([]any)[0].(map[string]any)["dims"].([]any)
		dims[1].(map[string]any)["values"] = []any{map[string]any{"kind": "prefix", "value": "first_party"}, map[string]any{"kind": "other"}}
		om, err := WalletOmegaFromJSON(j)
		if err != nil {
			t.Fatal(err)
		}
		o.Omega = om
		o.Sensitivity = map[string]string{"recipient": "critical"}
	})
	f, err := c.frictionOf(c.o.Omega.Verb("pay"), [][]int{{0}, {0}}, 1, nil, false)
	if err != nil || f != "typed" {
		t.Fatalf("a prefix of a trusted level spans levels it does not name: %q %v", f, err)
	}
}

func TestWalletChannelK8xHoldEvidenceAtTheMinimum(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := &walletItem{card: map[string]any{"friction": "hold"}}
	r, err := c.tierEvidence(it, map[string]any{"answer": "yes", "holdMs": jsNumber(WalletMinHoldMs)}, "q1")
	if err != nil || r["ok"] != true {
		t.Fatalf("a hold of exactly the minimum counts: %v %v", r, err)
	}
	r, err = c.tierEvidence(it, map[string]any{"answer": "yes", "holdMs": jsNumber(WalletMinHoldMs - 1)}, "q1")
	kwcCode(t, r, err, "tier_evidence")
}

func TestWalletChannelK8xDeviceEvidenceWithoutACredentialId(t *testing.T) {
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Device = &WalletDevice{RPID: "shop.example", Origins: []string{"https://shop.example"}, Credentials: map[string]any{"": map[string]any{"kty": "EC"}}}
	})
	it := &walletItem{card: map[string]any{"friction": "device"}}
	resp := map[string]any{"answer": "yes", "webauthn": map[string]any{"authenticator_data": "AAAA", "client_data_json": "AAAA", "signature": "AAAA"}}
	r, err := c.tierEvidence(it, resp, "q1")
	kwcCode(t, r, err, "tier_evidence")
	if got := fmt.Sprint(r["reason"]); got != "unknown credential or malformed assertion" {
		t.Fatalf("a missing credential id looks nothing up: %q", got)
	}
}
