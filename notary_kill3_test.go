package pca

import (
	"encoding/json"
	"testing"
)

func TestM5xNotaryValidSessionNeedsAnObject(t *testing.T) {
	for _, s := range []any{nil, "x", []any{}, 1.0} {
		if nyValidSession(s) {
			t.Fatalf("%v is not a session", s)
		}
	}
}

// A correctly signed attestation over a structurally invalid session is still refused.
func TestM5xVerifyNotaryAttestationRefusesSignedInvalidSession(t *testing.T) {
	att, _, key := nyKillNotarize(t, map[string]any{"a": "b"}, 1000)
	if !VerifyNotaryAttestation(att, key) {
		t.Fatal("control: the notarized attestation verifies")
	}
	bad := nyKillCopy(att["session"].(map[string]any))
	bad["v"] = json.Number("2")
	msg, err := NotaryMessage(bad)
	if err != nil {
		t.Fatal(err)
	}
	re := nyKillCopy(att)
	re["session"] = bad
	re["sig"] = b64.EncodeToString(key.Sign(msg))
	if VerifyNotaryAttestation(re, key) {
		t.Fatal("a signed session with v != 1 must be refused")
	}
}
