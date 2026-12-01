package pca

import (
	"strings"
	"testing"
)

func TestIsProvPathKill(t *testing.T) {
	cases := map[string]bool{
		"action.params.amount":      true,
		"action.params.a_1":         true,
		"action.params.__proto__":   false,
		"action.params.constructor": false,
		"action.params.prototype":   false,
		"action.params.":            false,
		"action.params.bad-name":    false,
		"params.amount":             false,
	}
	for k, want := range cases {
		if got := IsProvPath(k); got != want {
			t.Fatalf("IsProvPath(%q) = %v, want %v", k, got, want)
		}
	}
}

func TestParseLabelRefKill(t *testing.T) {
	digest := strings.Repeat("A", 43)
	r, f, ok := ParseLabelRef("pca-labels:" + digest + "#amount")
	if !ok || r != digest || f != "amount" {
		t.Fatalf("well formed: %q %q %v", r, f, ok)
	}
	for _, bad := range []string{"other:" + digest + "#amount", "pca-labels:" + digest, "pca-labels:" + digest + "#", "pca-labels:short#amount", ""} {
		if r, f, ok := ParseLabelRef(bad); ok || r != "" || f != "" {
			t.Fatalf("%q must be refused: %q %q %v", bad, r, f, ok)
		}
	}
}
