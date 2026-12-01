package pca

import "testing"

func TestP5xDigestHeaderEmptyListReturnsEmptyString(t *testing.T) {
	v, err := WebBotAuthContentDigestHeaderValue("", []string{})
	if err == nil || v != "" || err.Error() != "contentDigestHeader: name at least one algorithm" {
		t.Fatalf("got %q %v", v, err)
	}
}

func TestP5xDigestHeaderRepeatDoesNotStopTheList(t *testing.T) {
	v, err := WebBotAuthContentDigestHeaderValue("", []string{"sha-256", "sha-256", "sha-512"})
	if err != nil {
		t.Fatal(err)
	}
	want, err := WebBotAuthContentDigestHeaderValue("", []string{"sha-256", "sha-512"})
	if err != nil || v != want {
		t.Fatalf("got %q want %q (%v)", v, want, err)
	}
}

func TestP5xDigestHeaderBadBodyIsAnError(t *testing.T) {
	v, err := WebBotAuthContentDigestHeaderValue(42, nil)
	if err == nil || v != "" || err.Error() != "the body must be a string or bytes" {
		t.Fatalf("got %q %v", v, err)
	}
}

func TestP5xVerifyDigestBadBodyFails(t *testing.T) {
	h := wbaKillShaEmpty
	got := WebBotAuthVerifyContentDigest(&h, 42, nil)
	if got["valid"] != false || got["reason"] != "malformed Content-Digest: the body must be a string or bytes" {
		t.Fatalf("got %v", got)
	}
}
