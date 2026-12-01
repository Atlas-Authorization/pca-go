package pca

import (
	"strings"
	"testing"
)

func TestN4xDigestBytesRefusesBadBody(t *testing.T) {
	d, err := WebBotAuthContentDigestBytes(42, "sha-256")
	if err == nil || d != nil || err.Error() != "the body must be a string or bytes" {
		t.Fatalf("got %v %v", d, err)
	}
}

func TestN4xDigestHeaderUnsupportedAlgReturnsEmpty(t *testing.T) {
	v, err := WebBotAuthContentDigestHeaderValue("", []string{"md5"})
	if err == nil || v != "" || !strings.Contains(err.Error(), "unsupported algorithm md5") {
		t.Fatalf("got %q %v", v, err)
	}
}
