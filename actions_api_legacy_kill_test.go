package pca

import (
	"reflect"
	"testing"
)

// actions_api_legacy.go ActionReleasedBuiltinDefs: attested defs gain a confirmed review that keeps the old members; others are
// returned unchanged, in every position.
func TestReleasedBuiltinDefsAttachAttestation(t *testing.T) {
	att := map[string]any{"sig": "s"}
	ActionBuiltinRelease.Attestations["kill.b"] = att
	defer delete(ActionBuiltinRelease.Attestations, "kill.b")

	plain := map[string]any{"verb": "kill.a"}
	attested := map[string]any{"verb": "kill.b", "review": map[string]any{"note": "n"}}
	for name, in := range map[string][]map[string]any{"plain first": {plain, attested}, "attested first": {attested, plain}} {
		out := ActionReleasedBuiltinDefs(in)
		if len(out) != 2 {
			t.Fatalf("%s: %d", name, len(out))
		}
		for i, d := range in {
			if d["verb"] == "kill.a" {
				if !reflect.DeepEqual(out[i], plain) {
					t.Fatalf("%s: unattested def changed: %v", name, out[i])
				}
				continue
			}
			want := map[string]any{"verb": "kill.b", "review": map[string]any{"note": "n", "state": "confirmed", "attestation": att}}
			if !reflect.DeepEqual(out[i], want) {
				t.Fatalf("%s: attested def: %v", name, out[i])
			}
		}
	}
	if _, has := attested["review"].(map[string]any)["state"]; has {
		t.Fatal("the input def must not be modified")
	}
}
