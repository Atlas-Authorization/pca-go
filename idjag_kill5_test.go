package pca

import (
	"encoding/base64"
	"testing"
)

func TestP6xIdJagPrincipalNeedsOidcClaims(t *testing.T) {
	_, err := IdJagToPcaPrincipal(map[string]any{}, nil)
	idjKillErr(t, err, "idJagToPcaPrincipal: grant.oidcClaims is required")
}

func TestP6xIdJagCapabilityNeedsAPrincipalSecret(t *testing.T) {
	_, pub := idjKillKey(t, 1)
	_, err := IdJagToCapability(idjKillGrant(), IdJagCapabilityOptions{PrincipalPublic: pub, Holder: "h"})
	idjKillErr(t, err, "idJagToCapability: opts.principalSecret must be a Uint8Array")
}

func TestP6xIdJagSegmentRefusesUndecodableBase64EvenWhenAPrefixParses(t *testing.T) {
	seg := base64.RawURLEncoding.EncodeToString([]byte(`{"a":100}`))
	if got := idJagSegment("h."+seg+".s", 1); got["a"] == nil || got == nil {
		t.Fatalf("the clean segment parses: %v", got)
	}
	if got := idJagSegment("h."+seg+"!.s", 1); got != nil {
		t.Fatalf("a segment with a stray character is refused whole: %v", got)
	}
}

func TestP6xFormRequestOrdersLargeArrayIndexes(t *testing.T) {
	big := []formEntry{{"2147483649", strPtr("b")}, {"2147483648", strPtr("a")}}
	if r := formRequest("u", big, nil); r.Body != "2147483648=a&2147483649=b" {
		t.Fatalf("indexes above 2^31 still sort numerically: %q", r.Body)
	}
}

func TestP6xFormRequestKeepsRepeatedNamesInInsertionOrder(t *testing.T) {
	dup := []formEntry{{"1", strPtr("a")}, {"1", strPtr("b")}}
	if r := formRequest("u", dup, nil); r.Body != "1=a&1=b" {
		t.Fatalf("equal indexes keep their order: %q", r.Body)
	}
}
