package pca

import (
	"strings"
	"testing"
)

func TestN7xSignRegistryDocRefusesUnknownAlg(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	out, err := SignRegistryDoc("d", map[string]any{"a": "b"}, "kid", kp, &SuiteOpts{Alg: "no-such-alg"})
	if out != nil || err == nil || !strings.Contains(err.Error(), `signWithSuite: unknown signature alg "no-such-alg"`) {
		t.Fatalf("unknown alg: %v %v", out, err)
	}
}
