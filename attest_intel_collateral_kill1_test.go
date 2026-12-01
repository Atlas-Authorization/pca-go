package pca

import (
	"strings"
	"testing"
)

// The size cap is inclusive: exactly maxLenientJSONBytes passes the size gate (and then fails to find the member).
func TestP2xVerifySignedJSONSizeCapInclusive(t *testing.T) {
	at := strings.Repeat(" ", maxLenientJSONBytes)
	if _, why := verifySignedJSON(at, "tcbInfo", certKey{}); why != "tcbInfo not found / malformed" {
		t.Fatalf("at the cap: %q", why)
	}
	if _, why := verifySignedJSON(at+" ", "tcbInfo", certKey{}); why != "tcbInfo: malformed JSON segment: input too large" {
		t.Fatalf("over the cap: %q", why)
	}
}
