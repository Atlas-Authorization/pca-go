package pca

import "testing"

func TestKill3OAuthPrmPathDotSegments(t *testing.T) {
	const base = "/.well-known/oauth-protected-resource"
	for in, want := range map[string]string{
		"https://a.com/x/%2e/y":  base + "/x/y",
		"https://a.com/x/y/..":   base + "/x/",
		"https://a.com/x/.":      base + "/x/",
		"https://a.com/../x":     base + "/x",
		"https://a.com":          base,
		"https://a.com?q=1":      base + "?q=1",
		"https://a.com/x/%2E%2e": base,
	} {
		got, err := PrmPathForResource(in)
		if err != nil || got != want {
			t.Errorf("%s: %q %v want %q", in, got, err, want)
		}
	}
}

func TestKill3OAuthPrmEmptyResourceMessage(t *testing.T) {
	const want = "protectedResourceMetadata: `resource` (the RS id = PCActn audience) is required"
	if _, err := ProtectedResourceMetadata(PRMOptions{}); err == nil || err.Error() != want {
		t.Fatalf("%v", err)
	}
	if _, err := ProtectedResourceMetadata(PRMOptions{NotStrict: true}); err == nil || err.Error() != want {
		t.Fatalf("%v", err)
	}
}

func TestKill3OAuthParsePRMShape(t *testing.T) {
	if _, err := ParsePRM("str", nil, true); err == nil || err.Error() != "parseProtectedResourceMetadata: not an object" {
		t.Fatalf("%v", err)
	}
	doc := map[string]any{"resource": "https://a.com", "bearer_methods_supported": []any{"header"}, "pca_action_header": "PCA-Action",
		"pca_signature_suites": []any{"s"}, "pca_versions": []any{1.0}}
	if _, err := ParsePRM(doc, nil, true); err == nil || err.Error() != "parseProtectedResourceMetadata: missing embedded `pca` discovery document" {
		t.Fatalf("%v", err)
	}
}

func TestKill3OAuthChallengeRefusalsReturnEmpty(t *testing.T) {
	bad := "a\"b"
	if s, err := quotedParam(bad); err == nil || s != "" {
		t.Fatalf("%q %v", s, err)
	}
	cases := map[string]struct {
		url string
		o   WWWAuthOptions
	}{
		"url":   {bad, WWWAuthOptions{}},
		"error": {"https://a.com/p", WWWAuthOptions{Error: &bad}},
		"scope": {"https://a.com/p", WWWAuthOptions{Scope: bad}},
		"first": {"https://a.com/p", WWWAuthOptions{PcaChallenge: "\nPCA realm=\"x\""}},
	}
	for name, c := range cases {
		if s, err := WWWAuthenticate(c.url, c.o); err == nil || s != "" {
			t.Errorf("%s: %q %v", name, s, err)
		}
	}
}
