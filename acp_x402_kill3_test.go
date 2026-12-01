package pca

import "testing"

func TestP2xAcpStableArraysUseTheStableObjectForm(t *testing.T) {
	// an undefined member inside an object is kept as null by acpStable (JSON.stringify would drop it)
	got := acpStable([]any{"a", map[string]any{"k": acpU, "b": "x"}})
	if want := `["a",{"b":"x","k":null}]`; got != want {
		t.Fatalf("%s", got)
	}
}

func TestP2xAcpNormalizeX402V2NeedsAToken(t *testing.T) {
	const want = "x402 v2 payload is missing payload.token"
	for name, p := range map[string]map[string]any{
		"no payload":   {"x402Version": 2.0, "accepted": acpkReq()},
		"no token":     {"x402Version": 2.0, "payload": map[string]any{}, "accepted": acpkReq()},
		"empty token":  {"x402Version": 2.0, "payload": map[string]any{"token": ""}, "accepted": acpkReq()},
		"token number": {"x402Version": 2.0, "payload": map[string]any{"token": 5.0}, "accepted": acpkReq()},
	} {
		if r := AcpNormalizeX402Payload(p); r["ok"] != false || r["reason"] != want {
			t.Errorf("%s: %v", name, r)
		}
	}
	if r := AcpNormalizeX402Payload(map[string]any{"x402Version": 2.0, "payload": map[string]any{"token": "t"}, "accepted": acpkReq()}); r["ok"] != true {
		t.Errorf("valid: %v", r)
	}
}

func TestP2xAcpSettlementResponseFailureNeedsAReason(t *testing.T) {
	out, err := AcpX402SettlementResponse(map[string]any{"settled": false}, "eip155:8453")
	if out != nil || err == nil || err.Error() != "x402: errorReason is required on failure" {
		t.Fatalf("%v %v", out, err)
	}
	out, err = AcpX402SettlementResponse(map[string]any{"settled": false, "reason": "no funds"}, "eip155:8453")
	if err != nil || out["status"] != AcpX402HTTPStatus["failed"] {
		t.Fatalf("%v %v", out, err)
	}
}
