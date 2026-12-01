package pca

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func k14xAzPending(out map[string]any) map[string]any {
	ctx, _ := out["context"].(map[string]any)
	p, _ := ctx[AuthzenApprovalKey].(map[string]any)
	return p
}

// The pending approval's reason is the decision's first reason, else the tier text.
func TestK14xAzApprovalReasonIsFirstReasonElseTierText(t *testing.T) {
	p := map[string]any{"action": map[string]any{"verb": "v", "resource": "r", "params_digest": "d"}}
	for _, c := range []struct {
		reasons []any
		th      map[string]any
		want    string
	}{
		{nil, map[string]any{"t": 2.0}, "requires tier-2 co-sign"},
		{[]any{}, map[string]any{"t": 3.0}, "requires tier-3 co-sign"},
		{[]any{"only"}, map[string]any{"t": 2.0}, "only"},
		{[]any{"first", "second"}, map[string]any{"t": 2.0}, "first"},
	} {
		out := azApprovalRequired(p, &AuthzenDecision{RequiredThreshold: c.th, Reasons: c.reasons}, nil, 7)
		if got := k14xAzPending(out)["reason"]; got != c.want {
			t.Errorf("reasons %v: reason %v want %q", c.reasons, got, c.want)
		}
	}
}

// The approval id is the canonical hash of the action, the time and (only when the PCActn has one) its counter.
func TestK14xAzApprovalIdCoversCounter(t *testing.T) {
	act := map[string]any{"verb": "v", "resource": "r", "params_digest": "d"}
	d := &AuthzenDecision{RequiredThreshold: map[string]any{"t": 2.0}}
	body := func(counter any, has bool) string {
		b := map[string]any{"d": "atlas-pca/authzen/aarp/v1", "verb": "v", "resource": "r", "params_digest": "d", "at": jsNumber(7)}
		if has {
			b["counter"] = counter
		}
		id, err := HashCanonical(b)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	without := k14xAzPending(azApprovalRequired(map[string]any{"action": act}, d, nil, 7))["auth_req_id"]
	if without != body(nil, false) {
		t.Errorf("no counter: %v want %v", without, body(nil, false))
	}
	with := k14xAzPending(azApprovalRequired(map[string]any{"action": act, "counter": json.Number("5")}, d, nil, 7))["auth_req_id"]
	if with != body(json.Number("5"), true) {
		t.Errorf("counter 5: %v want %v", with, body(json.Number("5"), true))
	}
	if with == without {
		t.Error("the counter is part of the id")
	}
}

// Params of an action without a params object are an empty, non-nil object.
func TestK14xAzParamsOfDefaultsToEmptyObject(t *testing.T) {
	got := azParamsOf(map[string]any{"params": "not an object"})
	if got == nil || len(got) != 0 {
		t.Fatalf("want an empty non-nil map, got %#v", got)
	}
	want := map[string]any{"a": json.Number("1")}
	if g := azParamsOf(map[string]any{"params": want}); len(g) != 1 || g["a"] != json.Number("1") {
		t.Fatalf("own params: %v", g)
	}
}

// The PDP's clock is the configured one, else the wall clock.
func TestK14xAzPdpNow(t *testing.T) {
	if got := NewAuthzenPdp(AuthzenConfig{Now: func() int64 { return 123 }}).now(); got != 123 {
		t.Fatalf("configured clock: %d", got)
	}
	if got := NewAuthzenPdp(AuthzenConfig{}).now(); got < 1_700_000_000_000 {
		t.Fatalf("wall clock: %d", got)
	}
}

// A request whose attributes cannot be hashed fails closed as an evaluation error, not as a params_digest mismatch.
func TestK14xAzUnhashableParamsFailClosed(t *testing.T) {
	g := killFixGrant(t)
	req := map[string]any{"subject": map[string]any{"type": "user", "id": "alice"}, "action": map[string]any{"name": "refund"},
		"resource": map[string]any{"type": "orders", "id": "1"}}
	pc := killFixPCActn(t, g, killAction{Verb: "refund", Resource: "orders:1", Params: map[string]any{}})
	b, err := json.Marshal(pc)
	if err != nil {
		t.Fatal(err)
	}
	req["context"] = map[string]any{AuthzenActionKey: string(b)}
	pdp := NewAuthzenPdp(AuthzenConfig{
		Now: func() int64 { return killFixNow },
		Resolve: func(map[string]any) (*AuthzenContext, error) {
			return &AuthzenContext{Grant: g.Grant, Policy: map[string]any{}, ToAction: func(map[string]any) map[string]any {
				return map[string]any{"verb": "refund", "resource": "orders:1", "params": map[string]any{"x": math.NaN()}}
			}}, nil
		},
		Authorizer: func(map[string]any) (AuthzenAuthorizerResult, error) { return AuthzenAuthorizerResult{Allow: true}, nil },
	})
	out := pdp.Evaluate(req)
	if r := azKillAdminReason(t, out); out["decision"] != false || !strings.HasPrefix(r, "evaluation error (fail closed): ") {
		t.Fatalf("out %v", out)
	}
}
