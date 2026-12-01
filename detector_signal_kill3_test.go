package pca

import (
	"fmt"
	"strings"
	"testing"
)

func m4xDetPolicy(n int) map[string]any {
	ds := make([]any, n)
	for i := range ds {
		ds[i] = map[string]any{"id": fmt.Sprintf("d%c", 'a'+i), "keys": []any{map[string]any{"pk": "k"}}, "on_suspicious": "deny", "max_age_ms": jsNumber(1000)}
	}
	return map[string]any{"detectors": ds}
}

func TestM4xDetectorPolicySixteenDetectorsAreTheLimit(t *testing.T) {
	if e := DetectorPolicyError(m4xDetPolicy(16)); e != "" {
		t.Fatalf("16 detectors are within the limit: %q", e)
	}
	if e := DetectorPolicyError(m4xDetPolicy(17)); e != "detectors must hold at most 16 entries" {
		t.Fatalf("17 are over it: %q", e)
	}
}

func TestM4xDetectorPolicyRefusesAPinThatIsNotAnObject(t *testing.T) {
	p := m4xDetPolicy(1)
	p["detectors"].([]any)[0].(map[string]any)["keys"] = []any{"not-an-object"}
	if e := DetectorPolicyError(p); e != "detector 'da': keys must hold 1..8 pins" {
		t.Fatalf("%q", e)
	}
}

func TestM4xDetectorSignalRejectsAReceiptOfAnUndeclaredDetector(t *testing.T) {
	in := n7xDetInput(t, nil, func(ctx DetectorAdapterContext) []any { return []any{n7xRec(t, ctx, []string{"x"})} })
	in["policy"].(map[string]any)["detectors"].([]any)[0].(map[string]any)["id"] = "other"
	o := DetectorSignal(in)
	if o.Signal != "deny" || len(o.Rejected) != 1 || o.Rejected[0].Index != 0 || !strings.Contains(o.Rejected[0].Reason, "undeclared detector 'gw'") {
		t.Fatalf("%+v", o)
	}
}
