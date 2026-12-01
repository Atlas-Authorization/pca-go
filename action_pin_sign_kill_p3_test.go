package pca

import "testing"

func TestP3xRegistryAlgUnknownReturnsEmpty(t *testing.T) {
	alg, err := registryAlg(&SuiteOpts{Alg: "no-such-alg"})
	if err == nil || alg != "" {
		t.Fatalf("%q %v", alg, err)
	}
}

func TestP3xSignRegistryDocNeedsKey(t *testing.T) {
	out, err := SignRegistryDoc("d", map[string]any{"a": "b"}, "kid", nil, nil)
	if err == nil || out != nil {
		t.Fatalf("%v %v", out, err)
	}
}
