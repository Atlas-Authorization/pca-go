package pca

import "testing"

func TestP4xActionDefVersionIsOne(t *testing.T) {
	if ActionDefVersion != 1 {
		t.Fatalf("%d", ActionDefVersion)
	}
}

func TestP4xActionBuildRegistryAcceptsValidAndRejectsInvalid(t *testing.T) {
	defs := ActionCoreTraitDefs()
	reg, err := ActionBuildRegistry(defs, true)
	if err != nil || len(reg) != len(defs) || len(defs) == 0 {
		t.Fatalf("valid core defs: %v %d/%d", err, len(reg), len(defs))
	}
	for _, d := range defs {
		if reg[d.ID].ID != d.ID {
			t.Fatalf("missing %s", d.ID)
		}
	}
	// the reserved pca. namespace is refused outside core
	reg, err = ActionBuildRegistry(defs, false)
	ke, ok := err.(*ActionKitError)
	if err == nil || !ok || ke.Code != "bad_registry" || reg != nil || ke.Msg != ActionRegistryError(defs, false) || ke.Msg == "" {
		t.Fatalf("non-core pca. defs: %v %v", err, reg)
	}
}

func TestP4xActionMeetDecision(t *testing.T) {
	for _, c := range [][3]string{
		{"deny", "allow", "deny"}, {"allow", "deny", "deny"},
		{"escalate", "allow", "escalate"}, {"allow", "escalate", "escalate"},
		{"deny", "escalate", "deny"}, {"escalate", "deny", "deny"},
		{"allow", "allow", "allow"},
		{"x", "y", "x"}, // equal rank (both unknown) keeps the first
	} {
		if got := ActionMeetDecision(c[0], c[1]); got != c[2] {
			t.Errorf("meet(%s,%s)=%s want %s", c[0], c[1], got, c[2])
		}
	}
}
