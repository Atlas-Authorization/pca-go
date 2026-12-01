package pca

import "testing"

func TestNvidiaPublicKillM6RimStatusFailureReturnsEmptyString(t *testing.T) {
	xml, err := FetchNvidiaRim("abc", NvidiaRimFetchOptions{Fetch: nvPubKillStatusFetch(500, `{"rim":"aGk="}`)})
	if err == nil {
		t.Fatal("a 500 answer must be an error")
	}
	if xml != "" {
		t.Fatalf("a failed fetch must return an empty string, got %q", xml)
	}
}
