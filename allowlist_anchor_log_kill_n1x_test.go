package pca

import (
	"strings"
	"testing"
)

// allowlist_anchor_log.go AnchorAllowlistHead: re-anchoring an entry whose first head signing failed signs the missing head.
func TestN1xAnchorReanchorSignsMissingHead(t *testing.T) {
	g := l2gEd(t)
	entry := AnchorEntry{Issuer: "i", Version: 1, Digest: strings.Repeat("A", 43)}
	log := CreateAllowlistAnchorLog("inst", "p")
	if _, err := AnchorAllowlistHead(log, entry, AnchorSignOptions{Guardian: g, NowMs: 1 << 60}); err == nil {
		t.Fatal("an unsafe timestamp must fail the head signature")
	}
	if log.Latest() != nil || len(log.Entries()) != 1 {
		t.Fatalf("setup: head %v, %d entries", log.Latest(), len(log.Entries()))
	}
	if _, err := AnchorAllowlistHead(log, entry, AnchorSignOptions{Guardian: g, NowMs: 1000}); err != nil {
		t.Fatal(err)
	}
	if log.Latest() == nil || len(log.Entries()) != 1 {
		t.Fatalf("head %v, %d entries", log.Latest(), len(log.Entries()))
	}
}
