package pca

import "testing"

func TestP3xGnapPrintableBounds(t *testing.T) {
	for s, want := range map[string]bool{"a~b": true, "a!b": true, "a\x7fb": false, "a b": false, "": false} {
		if got := gnapPrintable(s); got != want {
			t.Errorf("gnapPrintable(%q) = %t, want %t", s, got, want)
		}
	}
}

func TestP3xGnapPctEncodesOutsideTheVisibleRangeAndTheSet(t *testing.T) {
	for _, c := range []struct{ in, set, want string }{
		{"!~ \x7f\xff", "", "!~%20%7F%FF"},
		{"\x0f\x10\xab", "", "%0F%10%AB"},
		{"a:b", ":", "a%3Ab"},
		{"a:b", "", "a:b"},
		{"", ":", ""},
	} {
		if got := gnapPct(c.in, c.set); got != c.want {
			t.Errorf("gnapPct(%q, %q) = %q, want %q", c.in, c.set, got, c.want)
		}
	}
	for c, want := range map[byte]string{0xab: "ab", 0x0f: "0f", 0xf0: "f0", 0x00: "00"} {
		if got := hexByte(c); got != want {
			t.Errorf("hexByte(%#x) = %q, want %q", c, got, want)
		}
	}
}

func TestP3xGnapPercentDecodeDigits(t *testing.T) {
	want := string([]byte{0x09, 0x90, 0x2b, 0x00})
	if got := string(percentDecodeLenient("%09%90%2b%00")); got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestP3xGnapRedirectURLAuthorityHandling(t *testing.T) {
	for _, c := range []struct{ name, uri, want string }{
		{"a bang at the end of the query", "https://example.com/cb?x=!", "https://example.com/cb?x=%21&hash=H&interact_ref=R"},
		{"userinfo behind one slash", "https:/user:pw@example.com/cb", "https://user:pw@example.com/cb?hash=H&interact_ref=R"},
		{"userinfo behind three slashes", "https:///u@example.com/cb", "https://u@example.com/cb?hash=H&interact_ref=R"},
		{"an at sign in the path is no userinfo", "https://example.com/a@b", "https://example.com/a@b?hash=H&interact_ref=R"},
		{"app scheme with userinfo", "myapp://u:p@cb/x", "myapp://u:p@cb/x?hash=H&interact_ref=R"},
		{"app scheme without a path", "myapp://cb?x=1", "myapp://cb?x=1&hash=H&interact_ref=R"},
		{"app scheme with an empty host", "myapp:///x", "myapp:///x?hash=H&interact_ref=R"},
	} {
		got, err := gnapRedirectURL(c.uri, "H", "R")
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
		}
	}
	if got, err := gnapRedirectURL("", "H", "R"); err == nil || got != "" {
		t.Errorf("an empty uri: %q %v", got, err)
	}
}

func TestP3xGnapVerifyHashRefusalIsNotAMatch(t *testing.T) {
	ok, err := GnapVerifyInteractionHash("x", map[string]any{"clientNonce": "c", "asNonce": "a", "interactRef": "r", "grantEndpoint": "https://as.example/grant", "hashMethod": "md5"})
	if ok || err == nil {
		t.Fatalf("got %t %v", ok, err)
	}
}

func TestP3xGnapApproveReportsAnUnusableHashMethod(t *testing.T) {
	s := l7giServer()
	it, _, err := s.Start(l7giReq())
	if err != nil {
		t.Fatal(err)
	}
	it.Finish.HashMethod = "md5"
	if out, err := s.Approve(it.ID); err == nil || out != nil {
		t.Fatalf("approved with an unsupported hash method: %v %v", out, err)
	}
}

func TestP3xGnapUserCodeIsEightCharacters(t *testing.T) {
	s := l7giServer()
	req := l7giReq()
	req["start"] = []any{"redirect", "user_code"}
	it, _, err := s.Start(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(it.UserCode) != 8 {
		t.Fatalf("user code %q", it.UserCode)
	}
}

func TestP3xGnapConsumeStateAndExpiryBoundary(t *testing.T) {
	now := 100.0
	s := NewGnapInteractionServer(GnapInteractionServerOptions{
		GrantEndpoint: "https://as.example/grant", Supports: []string{"redirect", "app", "user_code", "user_code_uri"},
		RedirectURI: func(id string) string { return "https://as.example/r/" + id }, AppURI: func(id string) string { return "app://as/" + id },
		UserCodeURI: "https://as.example/code", Now: func() float64 { return now },
	})
	it, _, err := s.Start(l7giReq())
	if err != nil {
		t.Fatal(err)
	}
	s.byRef["pending-ref"] = it.ID
	if _, err := s.Consume("pending-ref"); l7irCode(err) != "wrong_state" {
		t.Fatalf("a pending interaction: %v", err)
	}
	out, err := s.Approve(it.ID)
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := out["interactRef"].(string)
	now = it.ExpiresAt
	if got, err := s.Consume(ref); err != nil || got != it {
		t.Fatalf("at the expiry instant: %v %v", got, err)
	}
	it2, _, err := s.Start(l7giReq())
	if err != nil {
		t.Fatal(err)
	}
	now = 100
	out, err = s.Approve(it2.ID)
	if err != nil {
		t.Fatal(err)
	}
	ref2, _ := out["interactRef"].(string)
	now = it2.ExpiresAt + 1
	if _, err := s.Consume(ref2); l7irCode(err) != "expired" {
		t.Fatalf("after the expiry instant: %v", err)
	}
}
