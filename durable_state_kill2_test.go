package pca

import (
	"math"
	"os"
	"testing"
)

// an integral number past 2^53 prints as its shortest round-trip digits padded with zeros, as JavaScript does
func TestN1uDsJsNumLargeIntegralUsesShortestDigits(t *testing.T) {
	if got := dsJsNum(math.Pow(2, 69)); got != "590295810358705700000" {
		t.Fatalf("got %q", got)
	}
}

func TestN1uDsMyNsReadsThePidNamespaceLink(t *testing.T) {
	want, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		t.Skip("no /proc pid namespace link on this platform")
	}
	if got := dsMyNs(); got != want || got == "" {
		t.Fatalf("got %q, want %q", got, want)
	}
}
