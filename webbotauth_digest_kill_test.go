package pca

import "testing"

const wbaKillShaEmpty = "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"

// webbotauth_digest.go: nil algorithms mean sha-256 (an empty list refuses); a repeated algorithm is emitted once.
func TestWbaDigestHeaderDefaultAndRepeats(t *testing.T) {
	v, err := WebBotAuthContentDigestHeaderValue("", nil)
	if err != nil || v != wbaKillShaEmpty {
		t.Fatalf("nil algs: %q %v", v, err)
	}
	if _, err := WebBotAuthContentDigestHeaderValue("", []string{}); err == nil {
		t.Fatal("empty list must refuse")
	}
	v, err = WebBotAuthContentDigestHeaderValue("", []string{"sha-256", "sha-256"})
	if err != nil || v != wbaKillShaEmpty {
		t.Fatalf("repeat: %q %v", v, err)
	}
}
