package pca

import (
	"bytes"
	"strings"
	"testing"
)

func ckWant(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Errorf("error %v, want one containing %q", err, sub)
	}
}

func TestConnPercentDecoding(t *testing.T) {
	for in, want := range map[string]string{"%4": "%4", "%41": "A", "%0A": "\n", "a%": "a%", "%zz": "%zz", "%4g": "%4g"} {
		if got := string(connPctDecodeBytes(in)); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"%FF": "�", "a%FFb": "a�b", "x+y": "x y", "%C3%A9": "é", "%E2%82": "��"} {
		if got := connPctDecodeLoose(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
	for _, in := range []string{"%zz", "%4", "%", "%FF"} {
		if got, err := connDecodeURIComponent(in); got != "" || err == nil || err.Error() != "URI malformed" {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if got, err := connDecodeURIComponent("a%20b"); err != nil || got != "a b" {
		t.Errorf("%q %v", got, err)
	}
}

func TestConnParseURLFragmentAndQuery(t *testing.T) {
	for in, want := range map[string]string{"https://h.example/p#": "", "https://h.example/p#frag": "#frag", "https://h.example/p": ""} {
		u, err := connParseURL(in)
		if err != nil || u.hash != want {
			t.Errorf("%q: hash %q %v", in, u.hash, err)
		}
	}
	u, err := connParseURL("https://h.example/p?a=1")
	if err != nil || u.search != "?a=1" || u.query != "a=1" {
		t.Errorf("%+v %v", u, err)
	}
}

func TestConnEntriesShapes(t *testing.T) {
	got, err := connEntries([]any{"a", "b"})
	if err != nil || len(got) != 2 || got[0] != [2]any{"0", "a"} || got[1] != [2]any{"1", "b"} {
		t.Errorf("list: %v %v", got, err)
	}
	got, err = connEntries("ab")
	if err != nil || len(got) != 2 || got[0] != [2]any{"0", "a"} || got[1] != [2]any{"1", "b"} {
		t.Errorf("text: %v %v", got, err)
	}
	if got, err := connEntries(nil); got != nil || err == nil || err.Error() != "Cannot convert undefined or null to object" {
		t.Errorf("nil: %v %v", got, err)
	}
	if got, err := connEntries(5.0); got != nil || err != nil {
		t.Errorf("number: %v %v", got, err)
	}
}

func TestConnJWTExpiryReads(t *testing.T) {
	enc := func(s string) string { return "h." + b64.EncodeToString([]byte(s)) + ".s" }
	for name, tok := range map[string]string{"two parts": "a.b", "bad base64": "a.!!.c", "bad json": enc("{"), "not an object": enc("[1]"), "no exp": enc("{}"), "text exp": enc(`{"exp":"x"}`)} {
		if f, ok := connJWTExpiryMs(tok); f != 0 || ok {
			t.Errorf("%s: %v %v", name, f, ok)
		}
	}
	if f, ok := connJWTExpiryMs(enc(`{"exp":100}`)); !ok || f != 100000 {
		t.Errorf("%v %v", f, ok)
	}
}

func TestConnU16PrefixSurrogates(t *testing.T) {
	for _, c := range []struct {
		s    string
		n    int
		want string
	}{{"a\U0001F600", 2, "a"}, {"\U0001F600\U0001F600", 1, ""}, {"\U00010000", 1, ""}, {"a\U0001F600", 3, "a\U0001F600"}, {"abc", 2, "ab"}, {"abc", 5, "abc"}} {
		if got := connU16Prefix(c.s, c.n); got != c.want {
			t.Errorf("%q %d: %q want %q", c.s, c.n, got, c.want)
		}
	}
}

func TestConnVaultErrorAndCloneDetails(t *testing.T) {
	e := newNotAuthorized("no", map[string]bool{"chain": true})
	if e.Checks == nil || !e.Checks["chain"] {
		t.Errorf("checks lost: %+v", e)
	}
	aud := "aud"
	c := &Connection{AgentID: "a", Authority: ConnectionAuthority{Audience: &aud}}
	cl := CloneConnection(c)
	*cl.Authority.Audience = "changed"
	if aud != "aud" {
		t.Error("the clone shares the audience with the original")
	}
}

func TestConnLocalKeyWrapperRing(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	w, err := NewLocalKeyWrapper(map[string][]byte{"k1": key}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	id, wrapped, err := w.Wrap([]byte("dek"), []byte("aad"))
	if err != nil || id != "k1" {
		t.Fatalf("active id %q: %v", id, err)
	}
	if got, err := w.Unwrap("k1", wrapped, []byte("aad")); err != nil || string(got) != "dek" {
		t.Errorf("%q %v", got, err)
	}
	if got, err := w.Unwrap("nope", wrapped, []byte("aad")); err == nil || got != nil || err.Error() != "unknown key id" {
		t.Errorf("unknown key: %q %v", got, err)
	}
	if err := w.AddKey("short", []byte{1, 2}); err == nil {
		t.Error("a short key was added")
	}
}

func TestConnDecryptFieldFaults(t *testing.T) {
	key := bytes.Repeat([]byte{2}, 32)
	w, _ := NewLocalKeyWrapper(map[string][]byte{"k1": key}, "k1")
	k := ConnectionKey{AgentID: "a", Provider: "p", ConnectionID: "c"}
	env, err := connEncryptField(w, k, "accessToken", "tok")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := connDecryptField(w, k, "accessToken", env); err != nil || got != "tok" {
		t.Fatalf("round trip: %q %v", got, err)
	}
	parts := strings.Split(env, ".")
	bad := append([]string{}, parts...)
	bad[2] = "!"
	if got, err := connDecryptField(w, k, "accessToken", strings.Join(bad, ".")); got != "" || err == nil || err.Error() != "bad encoding" {
		t.Errorf("a wrapped key that is not b64u: %q %v", got, err)
	}
	other, _ := NewLocalKeyWrapper(map[string][]byte{"k2": key}, "k2")
	if got, err := connDecryptField(other, k, "accessToken", env); got != "" || err == nil || err.Error() != "unknown key id" {
		t.Errorf("an unknown wrapping key: %q %v", got, err)
	}
	first := "A"
	if parts[3][0] == 'A' {
		first = "B"
	}
	bad = append([]string{}, parts...)
	bad[3] = first + parts[3][1:]
	if got, err := connDecryptField(w, k, "accessToken", strings.Join(bad, ".")); got != "" || err == nil || err.Error() != "decrypt failed" {
		t.Errorf("a tampered record: %q %v", got, err)
	}
}

func TestConnSignReleaseReceiptSeedLength(t *testing.T) {
	if r, err := SignReleaseReceipt(map[string]any{"a": "b"}, []byte{1}); r != nil || err == nil {
		t.Errorf("%v %v", r, err)
	}
}

func TestConnVaultDefaultsAndFieldNames(t *testing.T) {
	f := false
	def := "default"
	v, err := NewTokenVault(TokenVaultOptions{Strict: &f, InsecureSkipPlanRootCheck: true, Store: NewInMemoryConnectionStore(), DefaultConnectionID: def})
	if err != nil {
		t.Fatal(err)
	}
	c, err := v.PutConnection(PutConnectionOptions{AgentID: "a", Provider: "p", AccessToken: "t", ExpiresAt: 1e15, Scopes: []string{"s"}, AuthorityPrincipal: "who"})
	if err != nil || c.CreatedAt <= 0 {
		t.Errorf("the default clock: %+v %v", c, err)
	}
	_, err = v.PutConnection(PutConnectionOptions{Provider: "p", AccessToken: "t", ExpiresAt: 1e15, AuthorityPrincipal: "who"})
	ckWant(t, err, "putConnection: agentId must be a non-empty string")
}

func ckExtractor(t *testing.T, spec map[string]any) func(map[string]any) (map[string]any, error) {
	t.Helper()
	ex, err := HttpExtractor(spec)
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func TestConnHttpExtractorSpecChecks(t *testing.T) {
	if ex, err := HttpExtractor(map[string]any{}); ex != nil || err == nil || err.Error() != "httpExtractor: url and method must be strings" {
		t.Errorf("%v", err)
	}
	for _, u := range []string{"http://h.example/p", "https://h.example/p?q=1", "https://h.example/p#f", "https://user@h.example/p", "https://user:pw@h.example/p"} {
		_, err := HttpExtractor(map[string]any{"method": "GET", "url": u})
		ckWant(t, err, "url must be https without query, fragment or userinfo")
	}
	// a host whose normal form is longer than its source must not read past the end of the url
	_, _ = HttpExtractor(map[string]any{"method": "GET", "url": "https://é.example/p"})
}

func TestConnHttpExtractorRequests(t *testing.T) {
	get := ckExtractor(t, map[string]any{"method": "GET", "url": "https://h.example/a/{x}/b/{x}"})
	_, err := get(map[string]any{"method": "GET", "url": "https://h.example/a/1/b/2"})
	ckWant(t, err, "parameter 'x' is carried twice")
	_, err = get(map[string]any{"method": "GET", "url": "not a url"})
	ckWant(t, err, "the url does not parse")
	_, err = get(map[string]any{"method": "GET", "url": 5.0})
	ckWant(t, err, "the url does not parse")

	q := ckExtractor(t, map[string]any{"method": "GET", "url": "https://h.example/a/{x}", "query": []any{"x"}})
	_, err = q(map[string]any{"method": "GET", "url": "https://h.example/a/1?x=2"})
	ckWant(t, err, "parameter 'x' is carried twice")

	js := ckExtractor(t, map[string]any{"method": "POST", "url": "https://h.example/a/{id}", "body": "json", "fixed": map[string]any{"kind": "x"}})
	hdr := map[string]any{"content-type": "application/json"}
	post := func(h map[string]any, body string) (map[string]any, error) {
		return js(map[string]any{"method": "POST", "url": "https://h.example/a/1", "headers": h, "body": body})
	}
	_, err = post(hdr, `{"kind":"y"}`)
	ckWant(t, err, "fixed member 'kind' has another value")
	_, err = post(hdr, `{"kind":"x","id":"1"}`)
	ckWant(t, err, "parameter 'id' is carried twice")
	if got, err := post(map[string]any{"Content-Type": "application/json", "content-type": "text/plain"}, `{"kind":"x"}`); err != nil || got["id"] != "1" || len(got) != 1 {
		t.Errorf("the first content-type header decides: %v %v", got, err)
	}

	form := ckExtractor(t, map[string]any{"method": "POST", "url": "https://h.example/f/{id}", "body": "form"})
	fh := map[string]any{"content-type": "application/x-www-form-urlencoded"}
	send := func(body string) (map[string]any, error) {
		return form(map[string]any{"method": "POST", "url": "https://h.example/f/1", "headers": fh, "body": body})
	}
	if got, err := send("a"); err != nil || got["a"] != "" || got["id"] != "1" {
		t.Errorf("a one-character body: %v %v", got, err)
	}
	_, err = send("a=1&a=2")
	ckWant(t, err, "form key 'a' is repeated")
	_, err = send("id=2")
	ckWant(t, err, "parameter 'id' is carried twice")
}
