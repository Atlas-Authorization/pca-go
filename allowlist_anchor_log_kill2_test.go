package pca

import (
	"strings"
	"testing"
)

func TestL4AnchorRequiresGuardianKey(t *testing.T) {
	entry := AnchorEntry{Issuer: "i", Version: 1, Digest: strings.Repeat("A", 43)}
	for name, g := range map[string]*KeyPair{"nil": nil, "empty": {}} {
		log := CreateAllowlistAnchorLog("inst", "p")
		_, err := AnchorAllowlistHead(log, entry, AnchorSignOptions{Guardian: g, NowMs: 1})
		if err == nil || err.Error() != "signTreeHead: a guardian key is required" {
			t.Fatalf("%s: got %v", name, err)
		}
		if len(log.Entries()) != 0 {
			t.Fatalf("%s: nothing is anchored without a key", name)
		}
	}
}
