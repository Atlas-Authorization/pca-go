package pca

import (
	"strings"
	"testing"
)

func l7giServer() *GnapInteractionServer {
	return NewGnapInteractionServer(GnapInteractionServerOptions{
		GrantEndpoint: "https://as.example/grant", Supports: []string{"redirect", "app", "user_code", "user_code_uri"},
		RedirectURI: func(id string) string { return "https://as.example/r/" + id }, AppURI: func(id string) string { return "app://as/" + id },
		UserCodeURI: "https://as.example/code", Now: func() float64 { return 100 },
	})
}

func l7giReq() map[string]any {
	return map[string]any{"start": []any{"redirect"}, "finish": map[string]any{"method": "redirect", "uri": "https://client.example/cb", "nonce": "abcdefgh12345"}}
}

func TestL7giUserCodeLengthBounds(t *testing.T) {
	for _, n := range []int{6, 12} {
		c, err := GnapNewUserCode(n)
		if err != nil || len(c) != n {
			t.Fatalf("n=%d: %q %v", n, c, err)
		}
		for _, r := range c {
			if !strings.ContainsRune(gnapCodeAlphabet, r) {
				t.Fatalf("%q outside the alphabet", c)
			}
		}
	}
	for _, n := range []int{5, 13} {
		c, err := GnapNewUserCode(n)
		if err == nil || err.Error() != "user code length 6..12" || c != "" {
			t.Fatalf("n=%d: %q %v", n, c, err)
		}
	}
}

func TestL7giNormCodeStripsExactlyTheJavaScriptSpaceAndDash(t *testing.T) {
	skipped := []rune{'-', '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff}
	for r := rune(0x2000); r <= 0x200a; r++ {
		skipped = append(skipped, r)
	}
	for _, r := range skipped {
		if got := gnapNormCode("a" + string(r) + "b"); got != "AB" {
			t.Errorf("U+%04X was kept: %q", r, got)
		}
	}
	for _, r := range []rune{0x1fff, 0x167f, 0x1681, 0x200b, 0x2027, 0x202a, 0x2030, 0x3001, 0xa1, '_'} {
		if got := gnapNormCode("a" + string(r) + "b"); got != "A"+string(r)+"B" {
			t.Errorf("U+%04X was dropped: %q", r, got)
		}
	}
}

func TestL7giAcceptFinishRequiresHashAndReference(t *testing.T) {
	ctx := map[string]any{"clientNonce": "c", "asNonce": "a", "grantEndpoint": "https://as.example/grant"}
	for name, cb := range map[string]map[string]any{
		"no reference":    {"hash": "h"},
		"empty reference": {"interact_ref": "", "hash": "h"},
		"no hash":         {"interact_ref": "r"},
		"non-string hash": {"interact_ref": "r", "hash": 5.0},
	} {
		_, err := GnapAcceptFinish(cb, ctx)
		if err == nil || err.Error() != "hash and interact_ref are required" || l7irCode(err) != "unknown_interaction" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestL7giInteractionIdentifiersHaveTheirLengths(t *testing.T) {
	s := l7giServer()
	it, res, err := s.Start(l7giReq())
	if err != nil {
		t.Fatal(err)
	}
	if len(it.ID) != 22 {
		t.Fatalf("id %q", it.ID)
	}
	if len(it.Finish.AsNonce) != 32 || res["finish"] != it.Finish.AsNonce {
		t.Fatalf("as nonce %q", it.Finish.AsNonce)
	}
	out, err := s.Approve(it.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ref, _ := out["interactRef"].(string); len(ref) != 24 {
		t.Fatalf("interact ref %q", ref)
	}
}

func TestL7giApproveReportsARedirectThatCannotBeBuilt(t *testing.T) {
	s := l7giServer()
	it, _, err := s.Start(l7giReq())
	if err != nil {
		t.Fatal(err)
	}
	it.Finish.URI = ""
	if out, err := s.Approve(it.ID); err == nil {
		t.Fatalf("approved with an unbuildable redirect: %v", out)
	}
}

func TestL7giFinalizeEndsTheInteraction(t *testing.T) {
	s := l7giServer()
	it, _, err := s.Start(l7giReq())
	if err != nil {
		t.Fatal(err)
	}
	s.Finalize(it.ID)
	if got := s.Get(it.ID).State; got != "finalized" {
		t.Fatalf("state %q", got)
	}
	s.Finalize("unknown") // no such interaction: nothing happens
}

func TestL7giFormDecode(t *testing.T) {
	if got := gnapFormDecode("%ff"); got != "�" {
		t.Errorf("invalid UTF-8: %q", got)
	}
	if got := gnapFormDecode("a+b%C3%A9"); got != "a bé" {
		t.Errorf("valid UTF-8: %q", got)
	}
}

func TestL7giPercentDecodeLenient(t *testing.T) {
	want := string([]byte{0xfa, 0xaf, 0xfa, 0xaf}) + "%zz%4"
	if got := string(percentDecodeLenient("%fa%af%FA%AF%zz%4")); got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestL7giFormEncode(t *testing.T) {
	if got := gnapFormEncode("a b*-._~!"); got != "a+b*-._%7E%21" {
		t.Errorf("got %q", got)
	}
	if got := gnapFormEncode("/:@[`{"); got != "%2F%3A%40%5B%60%7B" {
		t.Errorf("got %q", got)
	}
	if got := gnapFormEncode("09azAZ"); got != "09azAZ" {
		t.Errorf("got %q", got)
	}
}

func TestL7giRedirectURL(t *testing.T) {
	for _, c := range []struct{ name, uri, want string }{
		{"trailing space is trimmed", "https://example.com/cb?x=1 ", "https://example.com/cb?x=1&hash=H&interact_ref=R"},
		{"app scheme with an authority", "myapp://cb/path?x=1", "myapp://cb/path?x=1&hash=H&interact_ref=R"},
		{"app scheme starting with a query", "myapp:?x=1", "myapp:?x=1&hash=H&interact_ref=R"},
		{"special scheme with one slash", "https:/example.com/cb?x=1", "https://example.com/cb?x=1&hash=H&interact_ref=R"},
		{"user and password", "https://user:pw@example.com/cb", "https://user:pw@example.com/cb?hash=H&interact_ref=R"},
		{"user only", "https://user@example.com/cb", "https://user@example.com/cb?hash=H&interact_ref=R"},
		{"repeated parameter", "https://example.com/cb?hash=a&x=1&hash=b&y=2", "https://example.com/cb?hash=H&x=1&y=2&interact_ref=R"},
	} {
		got, err := gnapRedirectURL(c.uri, "H", "R")
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
		}
	}
}
