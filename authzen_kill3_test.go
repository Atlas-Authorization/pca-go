package pca

import (
	"encoding/json"
	"testing"
)

// A proof with a valid wire form that fails a later check is reported check by check: wire passes, audience fails.
func TestN7zAuthzenVerifyDenyKeepsPassingWireStatus(t *testing.T) {
	g := killFixGrant(t)
	req := map[string]any{"subject": map[string]any{"type": "user", "id": "alice"}, "action": map[string]any{"name": "refund"},
		"resource": map[string]any{"type": "orders", "id": "1"}}
	mapped := AuthzenDefaultToAction(req)
	pc := killFixPCActn(t, g, killAction{Verb: "refund", Resource: "orders:1", Params: map[string]any{}})
	b, err := json.Marshal(pc)
	if err != nil {
		t.Fatal(err)
	}
	if mapped["verb"] != "refund" || mapped["resource"] != "orders:1" {
		t.Fatalf("mapped %v", mapped)
	}
	req["context"] = map[string]any{AuthzenActionKey: string(b)}
	other := "not-" + killFixAud
	pdp := NewAuthzenPdp(AuthzenConfig{
		Now:      func() int64 { return killFixNow },
		Audience: &other,
		Resolve: func(map[string]any) (*AuthzenContext, error) {
			return &AuthzenContext{Grant: g.Grant, Policy: map[string]any{}}, nil
		},
		Authorizer: func(map[string]any) (AuthzenAuthorizerResult, error) { return AuthzenAuthorizerResult{Allow: true}, nil },
	})
	out := pdp.Evaluate(req)
	ctx, _ := out["context"].(map[string]any)
	adm, _ := ctx["reason_admin"].(map[string]any)
	checks, _ := adm["checks"].(map[string]any)
	if out["decision"] != false || adm["stage"] != "verify" {
		t.Fatalf("out %v", out)
	}
	if checks["wire"] != "pass" || checks["audience"] != "fail" {
		t.Errorf("checks %v", checks)
	}
}
