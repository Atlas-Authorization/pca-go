package pca

import "testing"

// A hardware-rooted passport verified through the value-level verifier: the attestation must be both ok and bound.
func TestP2xPassportValueHardwareAttestationBothFlags(t *testing.T) {
	issuer, subject := killFixKey("passport-issuer"), killFixKey("agent")
	pp, err := IssuePassport(map[string]any{"model_id": "m", "operator": "acme", "hardware_rooted": true, "issued_at": killFixNow})
	if err != nil {
		t.Fatal(err)
	}
	ev := map[string]any{"document": map[string]any{"nonce": "n"}, "at": killFixNow}
	sp, err := SignPassport(pp, issuer, subject.Public, 0, 0, killFixNow+3_600_000, ev, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := map[string]any{"trustedIssuers": []any{issuer.Public}, "now": jsNumber(float64(killFixNow + 500))}
	measured := map[string]any{"model_id": "m", "operator": "acme"}
	run := func(r map[string]any) map[string]any {
		h := PassportValueHooks{
			Revocation: func(string, string, string) (any, error) { return false, nil },
			Attest:     func(map[string]any, PassportBinding) (map[string]any, error) { return r, nil },
		}
		return VerifyPassportValue(sp, opts, h)
	}
	if v := run(map[string]any{"ok": true, "bound": true, "measured": measured}); v["ok"] != true {
		t.Fatalf("ok+bound must verify: %v", v)
	}
	for name, r := range map[string]map[string]any{
		"ok false":    {"ok": false, "bound": true, "measured": measured},
		"bound false": {"ok": true, "bound": false, "measured": measured},
		"both false":  {"ok": false, "bound": false, "measured": measured},
	} {
		if v := run(r); v["ok"] != false || v["reason"] != "hardware_attestation_failed" {
			t.Fatalf("%s: got %v", name, v)
		}
	}
	// the verifier's own reason is carried as the detail
	v := run(map[string]any{"ok": false, "reason": "why", "measured": measured})
	if v["detail"] != "why" {
		t.Fatalf("reason detail: %v", v)
	}
	// an absent optional digest on the passport is not required of the measurement (the key must exist on the passport to be compared)
	if v := run(map[string]any{"ok": true, "bound": true, "measured": map[string]any{"model_id": "m", "operator": "acme", "weights_digest": "x"}}); v["ok"] != true {
		t.Fatalf("extra measured member must not matter: %v", v)
	}
}
