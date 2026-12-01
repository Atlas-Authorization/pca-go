package pca

import "testing"

// A call without params is an empty parameter object, not a missing one: the draft declares no required parameter, so it still plans.
func TestL4UndoPlanTreatsMissingParamsAsEmpty(t *testing.T) {
	d := killFixAttestedDefs(t)
	plan := ActionUndoPlan(d.Defs, d.Pins, d.Op("gmail.draft", nil))
	if plan == nil {
		t.Fatal("a draft call with no params still has an undo plan")
	}
	comp, _ := plan["compensation"].(map[string]any)
	if comp["verb"] != "gmail.delete" || comp["target_param"] != "message" {
		t.Fatalf("compensation: %v", comp)
	}
	if cp, _ := comp["params"].(map[string]any); cp == nil || len(cp) != 0 {
		t.Fatalf("no params are copied: %v", comp["params"])
	}
}
