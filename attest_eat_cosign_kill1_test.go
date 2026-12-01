package pca

import (
	"strings"
	"testing"
)

func n7xCosignKey(t *testing.T) *PqKeyPair {
	t.Helper()
	kp, err := GeneratePqKeyPair("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func TestN7xEatCanonicalVerdictBytesRefusesAnUnserializableTime(t *testing.T) {
	out, err := EatCanonicalVerdictBytes(map[string]any{"tier": "t"}, make(chan int))
	if err == nil || out != nil || !strings.Contains(err.Error(), "not serializable") {
		t.Fatalf("%q %v", out, err)
	}
}

func TestN7xEatCoSignRefusals(t *testing.T) {
	v := map[string]any{"tier": "t", "trustworthy": true}
	kp := n7xCosignKey(t)
	// a classical-only suite is refused for what it is, before any key check
	if out, err := EatCoSignAttestation(v, EatCoSignOptions{Suite: "ed25519"}); out != nil || err == nil || !strings.Contains(err.Error(), "is not an accepted post-quantum co-sign suite") {
		t.Fatalf("classical suite: %v %v", out, err)
	}
	// a verdict that cannot be serialised is refused
	if out, err := EatCoSignAttestation(map[string]any{"measured": nil}, EatCoSignOptions{Pq: kp, Now: 5}); out != nil || err == nil || !strings.Contains(err.Error(), "model_id") {
		t.Fatalf("null measured: %v %v", out, err)
	}
	// a hybrid suite needs the Ed25519 seed
	for _, secret := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
		out, err := EatCoSignAttestation(v, EatCoSignOptions{Suite: "hybrid-ed25519-ml-dsa-65", Pq: kp, EdSecret: secret})
		if out != nil || err == nil || !strings.Contains(err.Error(), "requires edSecret") {
			t.Fatalf("hybrid seed of %d bytes: %v %v", len(secret), out, err)
		}
	}
}

// Without an explicit clock the verifier reads the real one, so a fresh co-signature is neither stale nor from the future.
func TestN7xEatVerifyCoSignedUsesTheClockByDefault(t *testing.T) {
	kp := n7xCosignKey(t)
	signed, err := EatCoSignAttestation(map[string]any{"tier": "t", "trustworthy": true}, EatCoSignOptions{Pq: kp})
	if err != nil {
		t.Fatal(err)
	}
	r := EatVerifyCoSignedAttestation(signed, map[string]any{"maxAgeMs": jsNumber(600000)})
	if r["ok"] != true {
		t.Fatalf("%v", r)
	}
}
