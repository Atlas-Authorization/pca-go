package pca

import (
	"fmt"
	"strings"
	"testing"
)

// An empty-named element "<>" still counts as an opened element in the depth pre-scan.
func TestN6yRimXMLTooDeepEmptyTagCounts(t *testing.T) {
	if !rimXMLTooDeep(strings.Repeat("<a>", 64) + "<>") {
		t.Fatal("the 65th element, written <>, was not counted")
	}
	if rimXMLTooDeep(strings.Repeat("<a>", 63) + "<>") {
		t.Fatal("64 elements are allowed")
	}
}

// requireCrlFor naming the root index (== len(chain)-1) is refused; the last non-root index is accepted.
func TestN6yChainRevocationRequireIndexAtRootRefused(t *testing.T) {
	r := r11NewRig(t, true, true)
	crls := [][]byte{r.crl(t, r.ica, r.icaK), r.crl(t, r.root, r.rootK)}
	last := len(r.chain) - 1
	want := fmt.Sprintf("requireCrlFor index %d is not a non-root chain certificate", last)
	if got := checkNvidiaChainRevocation(r.chain, crls, g12Now, nil, []float64{float64(last)}); got != want {
		t.Fatalf("root index: %q want %q", got, want)
	}
	if got := checkNvidiaChainRevocation(r.chain, crls, g12Now, nil, []float64{float64(last - 1)}); got != "" {
		t.Fatalf("last non-root index: %q", got)
	}
}
