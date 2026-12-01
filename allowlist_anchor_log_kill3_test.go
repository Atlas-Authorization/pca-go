package pca

import (
	"strings"
	"testing"
)

// With two entries for one issuer and version, the FIRST match is the one whose digest is compared.
func TestM5xAnchorFirstDuplicateWins(t *testing.T) {
	a := strings.Repeat("A", 43)
	b := strings.Repeat("E", 43)
	log := CreateAllowlistAnchorLog("inst", "p")
	log.entries = []AnchorEntry{{Issuer: "i", Version: 1, Digest: a}, {Issuer: "i", Version: 1, Digest: b}}
	_, err := AnchorAllowlistHead(log, AnchorEntry{Issuer: "i", Version: 1, Digest: b}, AnchorSignOptions{NowMs: 1})
	want := "anchorAllowlistHead: this version is already anchored with a different digest"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
}
