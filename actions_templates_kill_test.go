package pca

import "testing"

// The reserved namespace is refused with an empty namespace and the bad_ns code.
func TestP6xActionCheckNsReservedPca(t *testing.T) {
	s, err := ActionCheckNs("pca")
	ce, ok := err.(*CodedError)
	if !ok || ce.Code != "bad_ns" || s != "" {
		t.Fatalf("%q %v", s, err)
	}
}
