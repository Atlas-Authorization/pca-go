package pca

import "testing"

// A JSON array is let through the object check, so it fails on the missing resource rather than as "not an object".
func TestN6xParsePRMArrayFailsOnMissingResource(t *testing.T) {
	if _, err := ParsePRM([]any{}, nil, true); err == nil || err.Error() != "parseProtectedResourceMetadata: missing `resource`" {
		t.Fatalf("%v", err)
	}
}

// A non-ASCII host is refused rather than normalized.
func TestN6xParseJSURLRefusesNonASCIIHost(t *testing.T) {
	if u, ok := parseJSURL("https://éxample.com/path"); ok || u != (jsURL{}) {
		t.Fatalf("%v %v", u, ok)
	}
	if _, ok := parseJSURL("https://example.com/path"); !ok {
		t.Fatal("an ASCII host must parse")
	}
}

func TestN6xWWWAuthenticateRefusalsReturnEmpty(t *testing.T) {
	if s, err := WWWAuthenticate("", WWWAuthOptions{}); s != "" || err == nil || err.Error() != "wwwAuthenticate: prmUrl is required" {
		t.Fatalf("empty url: %q %v", s, err)
	}
	bad := "a\"b"
	if s, err := WWWAuthenticate("https://a.com/p", WWWAuthOptions{Realm: &bad}); s != "" || err == nil {
		t.Fatalf("bad realm: %q %v", s, err)
	}
}
