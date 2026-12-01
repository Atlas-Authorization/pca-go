package pca

import (
	"strings"
	"testing"
)

func lane1ConnManifest() map[string]any {
	return map[string]any{"id": "acme", "displayName": "Acme", "authorizeUrl": "https://acme.example/auth", "tokenUrl": "https://acme.example/token",
		"scopesAvailable": []any{"a"}, "defaultScopes": []any{"a"}, "refresh": map[string]any{"mode": "none"}, "tokenPlacement": "bearer"}
}

func lane1ConnHas(issues []string, sub string) bool {
	for _, s := range issues {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func lane1ConnRegistry(t *testing.T) *ProviderRegistry {
	t.Helper()
	r := NewProviderRegistry()
	if _, err := r.Register(lane1ConnManifest(), RegisterOptions{}); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLane1ConnHTTPSURLWithoutPath(t *testing.T) {
	if !connIsHTTPSURL("https://example.com") {
		t.Error("an https URL with no path is valid")
	}
	if connIsHTTPSURL("https://{tenant}") || connIsHTTPSURL("https://{tenant}:8443/x") {
		t.Error("a host that is only a placeholder is refused")
	}
	if !connIsHTTPSURL("https://{tenant}.example.com/x") {
		t.Error("a placeholder inside a host name is fine")
	}
}

func TestLane1ConnURLVars(t *testing.T) {
	got := connURLVars("https://{a}.example.com/{b}")
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("the placeholder names are returned: %v", got)
	}
}

func TestLane1ConnScopeListShapes(t *testing.T) {
	m := lane1ConnManifest()
	m["scopesAvailable"] = []string{"a", "a"}
	_, issues := ValidateManifest(m)
	if !lane1ConnHas(issues, "scopesAvailable must be an array of strings") || lane1ConnHas(issues, "duplicates") {
		t.Errorf("a non-array list is only a shape problem: %v", issues)
	}
	m = lane1ConnManifest()
	m["defaultScopes"] = []string{"b"}
	_, issues = ValidateManifest(m)
	if !lane1ConnHas(issues, "defaultScopes must be an array of strings") || lane1ConnHas(issues, "subset") {
		t.Errorf("the subset rule needs both lists to be arrays: %v", issues)
	}
	m = lane1ConnManifest()
	m["scopesAvailable"] = []string{"a"}
	m["defaultScopes"] = []any{"b"}
	_, issues = ValidateManifest(m)
	if !lane1ConnHas(issues, "scopesAvailable must be an array of strings") || lane1ConnHas(issues, "subset") {
		t.Errorf("the subset rule needs both lists to be arrays: %v", issues)
	}
}

func TestLane1ConnCanonicalFailureIsReported(t *testing.T) {
	m := lane1ConnManifest()
	m["displayName"] = "\xed\xa0\x80"
	r := NewProviderRegistry()
	if _, err := r.Register(m, RegisterOptions{HasExpectedDigest: true, ExpectedDigest: ""}); err == nil || !strings.Contains(err.Error(), "lone surrogate") {
		t.Errorf("a manifest with no stable encoding cannot be pinned: %v", err)
	}
	if _, err := r.Register(m, RegisterOptions{}); err != nil {
		t.Fatal(err)
	}
	if d, err := CatalogDigest(r); err == nil || d != "" {
		t.Errorf("a catalog with an unhashable manifest has no digest: %q %v", d, err)
	}
}

func TestLane1ConnRandomTokenIs43Characters(t *testing.T) {
	s, err := connRandomToken()
	if err != nil || len(s) != 43 {
		t.Errorf("32 random bytes, base64url: %q %v", s, err)
	}
}

func TestLane1ConnSubstituteVarsFailureHasNoURL(t *testing.T) {
	if out, err := SubstituteVars("https://{x}.example.com/", nil); err == nil || out != "" {
		t.Errorf("a missing variable gives no URL: %q %v", out, err)
	}
}

func TestLane1ConnInfoOf(t *testing.T) {
	if _, err := connInfoOf("!https://example.com/"); err == nil {
		t.Error("only characters up to the space are trimmed")
	}
	got, err := connInfoOf("custom://user:pw@host:99/p#frag")
	want := connURLInfo{protocol: "custom:", username: "user", password: "pw", hostname: "host", hash: "#frag"}
	if err != nil || got != want {
		t.Errorf("a non-special URL is split by hand: %+v %v", got, err)
	}
}

func TestLane1ConnOrderedPairsStrings(t *testing.T) {
	got, err := connOrderedPairs("\U0001F600")
	if err != nil || len(got) != 2 || got[0] != [2]any{"0", "\xed\xa0\xbd"} || got[1] != [2]any{"1", "\xed\xb8\x80"} {
		t.Errorf("each half of a surrogate pair is its own WTF-8 string: %q %v", got, err)
	}
	if _, err := connOrderedPairs([]string{"x"}); err == nil || err.Error() != "extraParams must be an object" {
		t.Errorf("an unsupported type is refused: %v", err)
	}
}

func TestLane1ConnBuildAuthorizeURL(t *testing.T) {
	reg := lane1ConnRegistry(t)
	opts := func() map[string]any {
		return map[string]any{"clientId": "cid", "redirectUri": "https://app.example/cb"}
	}
	res, err := BuildAuthorizeUrl("acme", opts(), reg)
	if err != nil || res == nil || len(res.State) != 43 {
		t.Fatalf("a missing state is generated: %+v %v", res, err)
	}
	o := opts()
	o["extraParams"] = []string{"x"}
	if res, err := BuildAuthorizeUrl("acme", o, reg); err == nil || res != nil {
		t.Errorf("extraParams of an unsupported type is refused: %+v %v", res, err)
	}
	o = opts()
	o["pkce"] = map[string]any{"verifier": []any{strings.Repeat("a", 43)}}
	if _, err := BuildAuthorizeUrl("acme", o, reg); err == nil || err.Error() != "the PKCE verifier must be a string" {
		t.Errorf("a verifier that only reads as a string is refused: %v", err)
	}
	var plain map[string]any
	for _, m := range DefaultProviderRegistry().List() {
		if _, has := m["requiredVars"]; !has {
			plain = m
			break
		}
	}
	if plain == nil {
		t.Fatal("fixture broken: the built-in catalog has providers without requiredVars (google)")
	}
	if res, err := BuildAuthorizeUrl(plain["id"].(string), opts(), nil); err != nil || res == nil {
		t.Errorf("a nil registry is the default registry: %v", err)
	}
}

func TestLane1ConnParseTokenBodyExpiry(t *testing.T) {
	got, err := connParseTokenBody(map[string]any{"access_token": "x", "expires_in": float64(1)}, "p")
	if err != nil || !got.hasExpires || got.expiresInSecs != 1 {
		t.Errorf("an expiry of one second is kept: %+v %v", got, err)
	}
	got, _ = connParseTokenBody(map[string]any{"access_token": "x", "expires_in": float64(0)}, "p")
	if got.hasExpires {
		t.Error("a zero expiry is none")
	}
}

func TestLane1ConnUnknownProviderUsesDefaultRegistry(t *testing.T) {
	for name, f := range map[string]func(TokenExchangeArgs) (*Connection, error){"exchange": ExchangeCode, "refresh": RefreshTokens} {
		_, err := f(TokenExchangeArgs{ProviderID: "no-such-provider"})
		ce, ok := err.(*ConnectorError)
		if !ok || ce.Name != "UnknownProviderError" {
			t.Errorf("%s: a nil registry is the default one: %v", name, err)
		}
	}
}

func TestLane1ConnUpdateParamsUpdatesOnlyTheFirst(t *testing.T) {
	got := connUpdateParams([][2]string{{"k", "a"}, {"k", "b"}}, map[string]any{"k": "z"})
	if len(got) != 2 || got[0][1] != "z" || got[1][1] != "b" {
		t.Errorf("only the first matching parameter is updated: %v", got)
	}
}
