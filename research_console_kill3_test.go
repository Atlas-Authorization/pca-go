package pca

import "testing"

// A risk_claim without r, or a provenance without taint_level, adds no r / taint key to the event.
func TestM5xEventFromPCActnNoRiskNoTaint(t *testing.T) {
	p := map[string]any{"cap_chain": []any{}, "action": map[string]any{"verb": "v"}, "risk_claim": map[string]any{}, "provenance": map[string]any{}}
	e, err := EventFromPCActn(p, "auto", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := e["r"]; has {
		t.Fatalf("no r key expected: %v", e)
	}
	if _, has := e["taint"]; has {
		t.Fatalf("no taint key expected: %v", e)
	}
}

func TestM5xBuildConsoleRefusesNonNumericRisk(t *testing.T) {
	ev := map[string]any{"at": jsNumber(1), "agent": "a", "outcome": "auto", "r": "high"}
	res, err := BuildConsole([]any{ev})
	if err == nil || res != nil || err.Error() != "buildConsole: r must be a number" {
		t.Fatalf("got %v %v", res, err)
	}
}
