package pca

import "testing"

func TestP7xManifestChecksEachScopeListIndependently(t *testing.T) {
	_, issues := ValidateManifest(map[string]any{
		"authorizeUrl":    "https://idp.example/authorize",
		"tokenUrl":        "https://idp.example/token",
		"scopesAvailable": "not a list",
		"defaultScopes":   []any{"a", "a"},
	})
	want := map[string]bool{
		"scopesAvailable must be an array of strings": false,
		"defaultScopes must not contain duplicates":   false,
	}
	for _, is := range issues {
		if _, ok := want[is]; ok {
			want[is] = true
		}
	}
	for is, seen := range want {
		if !seen {
			t.Errorf("missing issue %q in %v", is, issues)
		}
	}
}

func TestP7xConnInfoOfHostForms(t *testing.T) {
	for _, c := range []struct{ in, host string }{
		{"https://[::1]/x", "[::1]"},
		{"https://[::1]:8080/x", "[::1]"},
		{"https://host:8080/x", "host"},
		{"https://host/x", "host"},
	} {
		got, err := connInfoOf(c.in)
		if err != nil || got.hostname != c.host {
			t.Errorf("%s: %+v %v", c.in, got, err)
		}
	}
}

func TestP7xConnInfoOfNonSpecialForms(t *testing.T) {
	if got, err := connInfoOf("custom:#f"); err != nil || got.hash != "#f" || got.protocol != "custom:" {
		t.Errorf("a fragment right after the scheme: %+v %v", got, err)
	}
	if got, err := connInfoOf("custom:abc@d"); err != nil || got.hostname != "" || got.username != "" {
		t.Errorf("no // means no authority: %+v %v", got, err)
	}
	if got, err := connInfoOf("custom://@host/p"); err != nil || got.hostname != "host" || got.username != "" {
		t.Errorf("an empty userinfo: %+v %v", got, err)
	}
}
