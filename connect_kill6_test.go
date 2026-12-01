package pca

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestP5xConnHexValBoundaries(t *testing.T) {
	for c, want := range map[byte]int{'0': 0, '9': 9, 'a': 10, 'f': 15, 'A': 10, 'F': 15, ':': -1, '/': -1, '`': -1, 'g': -1, '@': -1, 'G': -1} {
		if got := connHexVal(c); got != want {
			t.Errorf("connHexVal(%q) = %d, want %d", c, got, want)
		}
	}
	if got := string(connPctDecodeBytes("%00%9a")); got != "\x00\x9a" {
		t.Errorf("decoded %q", got)
	}
}

func TestP5xConnPctDecodeLooseKeepsTrailingAndAscii(t *testing.T) {
	for in, want := range map[string]string{"%FFa": "�a", "a%FF": "a�", "é%FFb": "é�b", "%FF%FF": "��"} {
		if got := connPctDecodeLoose(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
	if got, err := connDecodeURIComponent("a%41"); err != nil || got != "aA" {
		t.Errorf("%q %v", got, err)
	}
	if _, err := connDecodeURIComponent("a%4"); err == nil {
		t.Error("a truncated escape at the end must be refused")
	}
}

func TestP5xConnParseURLNormalisation(t *testing.T) {
	if _, err := connParseURL("foo://h.example/p"); err == nil {
		t.Error("a non-special scheme must be refused")
	}
	u, err := connParseURL("https://h.example/p?q=1 ")
	if err != nil || u.query != "q=1" {
		t.Errorf("trailing space: %+v %v", u, err)
	}
	u, err = connParseURL("https://h.example/p?q=1!")
	if err != nil || u.query != "q=1!" {
		t.Errorf("a printable last character is not trimmed: %+v %v", u, err)
	}
	u, err = connParseURL("https://h.example/p?q=1\t2")
	if err != nil || u.query != "q=12" {
		t.Errorf("a tab is dropped: %+v %v", u, err)
	}
	u, err = connParseURL("https://h.example/p#f?x")
	if err != nil || u.query != "" || u.search != "" || u.hash != "#f?x" {
		t.Errorf("a query mark inside the fragment: %+v %v", u, err)
	}
	u, err = connParseURL("https:u:p@h.example/x")
	if err != nil || u.username != "u" || u.password != "p" {
		t.Errorf("userinfo right after the scheme colon: %+v %v", u, err)
	}
}

func TestP5xConnJSTrimEveryWhitespace(t *testing.T) {
	for _, r := range []rune{'\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0x1680, 0x2000, 0x2005, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF} {
		if got := connJSTrim(string(r) + "x" + string(r)); got != "x" {
			t.Errorf("U+%04X is not trimmed: %q", r, got)
		}
	}
	for _, r := range []rune{0x200B, 0x1FFF, 0x2060, 0x1681, 0x3001, 0xFEFE, 0x2030, 0x205E, 0x202E, 0x2027} {
		if got := connJSTrim(string(r) + "x"); got != string(r)+"x" {
			t.Errorf("U+%04X must not be trimmed: %q", r, got)
		}
	}
}

func TestP5xConnCloneCopiesScopes(t *testing.T) {
	c := &Connection{Scopes: []string{"a"}, Authority: ConnectionAuthority{Scopes: []string{"b"}}}
	cl := CloneConnection(c)
	cl.Scopes[0] = "x"
	cl.Authority.Scopes[0] = "y"
	if c.Scopes[0] != "a" || c.Authority.Scopes[0] != "b" {
		t.Errorf("the clone shares its scopes: %v %v", c.Scopes, c.Authority.Scopes)
	}
}

func TestP5xConnU16PrefixCutEdges(t *testing.T) {
	for _, c := range []struct {
		s    string
		n    int
		want string
	}{{"\U0001F600", 0, ""}, {"\U0010FFFF", 1, ""}, {"a\U0010FFFF", 2, "a"}, {"ab", 0, ""}} {
		if got := connU16Prefix(c.s, c.n); got != c.want {
			t.Errorf("%q %d: %q want %q", c.s, c.n, got, c.want)
		}
	}
}

func TestP5xConnTokenResponseExpiresInBounds(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{{0.5, true}, {1.0, true}, {0.0, false}, {-1.0, false}} {
		r, err := connParseTokenResponse(map[string]any{"access_token": "t", "expires_in": c.v}, "p")
		if err != nil || r.hasExpires != c.want {
			t.Errorf("expires_in %v: %+v %v", c.v, r, err)
		}
	}
	r, _ := connParseTokenResponse(map[string]any{"access_token": "t", "expires_in": 0.5}, "p")
	if r.expiresInSecs != 0.5 {
		t.Errorf("expiresInSecs %v", r.expiresInSecs)
	}
}

func TestP5xConnJWTExpiryRefusesNonFinite(t *testing.T) {
	enc := func(s string) string { return "h." + b64.EncodeToString([]byte(s)) + ".s" }
	for _, body := range []string{`{"exp":1e999}`, `{"exp":-1e999}`, `{"exp":NaN}`} {
		if f, ok := connJWTExpiryMs(enc(body)); ok || f != 0 {
			t.Errorf("%s: %v %v", body, f, ok)
		}
	}
}

func TestP5xConnExtractorErrorsAndMessages(t *testing.T) {
	q := ckExtractor(t, map[string]any{"method": "GET", "url": "https://h.example/a/{x}", "query": []any{"k"}})
	_, err := q(map[string]any{"method": "GET", "url": "https://h.example/a/1?k=1&k=2"})
	ckWant(t, err, "query key 'k' is repeated")
	_, err = q(map[string]any{"method": "GET", "url": "https://h.example/a/%FF"})
	ckWant(t, err, "a path segment is not valid percent-encoding")

	js := ckExtractor(t, map[string]any{"method": "POST", "url": "https://h.example/a", "body": "json"})
	hdr := map[string]any{"content-type": "application/json"}
	post := func(body string) error {
		_, err := js(map[string]any{"method": "POST", "url": "https://h.example/a", "headers": hdr, "body": body})
		return err
	}
	ckWant(t, post(""), "the body is missing")
	ckWant(t, post("nope"), "the body is not strict JSON")
	ckWant(t, post("[1]"), "the body must be a JSON object")
}

type p5xFailWrap struct{ failAt, calls int }

func (w *p5xFailWrap) Wrap(dek, aad []byte) (string, []byte, error) {
	w.calls++
	if w.calls == w.failAt {
		return "", nil, errors.New("wrap refused")
	}
	return "k", append([]byte{}, dek...), nil
}

func (w *p5xFailWrap) Unwrap(id string, wrapped, aad []byte) ([]byte, error) {
	return wrapped, nil
}

func TestP5xConnEncryptFieldWrapFailure(t *testing.T) {
	k := ConnectionKey{AgentID: "a", Provider: "p", ConnectionID: "c"}
	got, err := connEncryptField(&p5xFailWrap{failAt: 1}, k, "access", "tok")
	if got != "" || err == nil || err.Error() != "wrap refused" {
		t.Errorf("%q %v", got, err)
	}
}

func TestP5xConnEnvelopeDecodeFaults(t *testing.T) {
	if _, err := connUnb64u("QQ\n"); err == nil || err.Error() != "bad encoding" {
		t.Errorf("a newline inside base64: %v", err)
	}
	k := ConnectionKey{AgentID: "a", Provider: "p", ConnectionID: "c"}
	w, err := NewLocalKeyWrapper(map[string][]byte{"k1": bytes.Repeat([]byte{4}, 32)}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	env, err := connEncryptField(w, k, "access", "tok")
	if err != nil {
		t.Fatal(err)
	}
	parts := bytes.Split([]byte(env), []byte("."))
	with := func(i int, v string) string {
		p := make([][]byte, len(parts))
		copy(p, parts)
		p[i] = []byte(v)
		return string(bytes.Join(p, []byte(".")))
	}
	for name, c := range map[string]struct {
		val  string
		want string
	}{
		"id not base64":  {with(1, "!"), "bad key id"},
		"id not utf8":    {with(1, b64.EncodeToString([]byte{0xff})), "bad key id"},
		"wrapped bad":    {with(2, "!"), "bad encoding"},
		"sealed bad":     {with(3, "!"), "bad encoding"},
		"sealed newline": {with(3, "QQ\n"), "bad encoding"},
	} {
		if got, err := connDecryptField(w, k, "access", c.val); got != "" || err == nil || err.Error() != c.want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

func TestP5xConnEncryptedStoreSetAndReencrypt(t *testing.T) {
	w, err := NewLocalKeyWrapper(map[string][]byte{"k1": bytes.Repeat([]byte{5}, 32)}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	inner := NewInMemoryConnectionStore()
	s := NewEncryptedConnectionStore(inner, w)
	if !s.Encrypted() {
		t.Error("the store must report that it encrypts")
	}
	key := ConnectionKey{AgentID: "a", Provider: "p", ConnectionID: "c"}
	if ok, err := s.Reencrypt(key); ok || err != nil {
		t.Errorf("a missing record: %v %v", ok, err)
	}
	if err := s.Set(&Connection{AgentID: "a", Provider: "p", ConnectionID: "c", AccessToken: "plain-access"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := inner.Get(key)
	if raw.AccessToken == "plain-access" || len(raw.AccessToken) < 5 || raw.AccessToken[:5] != "pca1." || raw.RefreshToken != nil {
		t.Errorf("stored form %+v", raw)
	}
	rt := "plain-refresh"
	if err := s.Set(&Connection{AgentID: "a", Provider: "p", ConnectionID: "c", AccessToken: "plain-access", RefreshToken: &rt}); err != nil {
		t.Fatal(err)
	}
	raw, _ = inner.Get(key)
	if raw.RefreshToken == nil || *raw.RefreshToken == rt || len(*raw.RefreshToken) < 5 || (*raw.RefreshToken)[:5] != "pca1." {
		t.Errorf("the refresh token was not sealed: %+v", raw)
	}
	if ok, err := s.Reencrypt(key); !ok || err != nil {
		t.Errorf("reencrypt: %v %v", ok, err)
	}
	got, err := s.Get(key)
	if err != nil || got.AccessToken != "plain-access" || got.RefreshToken == nil || *got.RefreshToken != rt {
		t.Errorf("after reencrypt: %+v %v", got, err)
	}
	// a record that is not an envelope makes Reencrypt fail closed
	if err := inner.Set(&Connection{AgentID: "a", Provider: "p", ConnectionID: "d", AccessToken: "plain"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Reencrypt(ConnectionKey{AgentID: "a", Provider: "p", ConnectionID: "d"}); ok || err == nil {
		t.Errorf("an unreadable record: %v %v", ok, err)
	}
}

func TestP5xConnEncryptedStoreSetWrapFailures(t *testing.T) {
	rt := "r"
	c := &Connection{AgentID: "a", Provider: "p", ConnectionID: "c", AccessToken: "t", RefreshToken: &rt}
	for _, failAt := range []int{1, 2} {
		inner := NewInMemoryConnectionStore()
		s := NewEncryptedConnectionStore(inner, &p5xFailWrap{failAt: failAt})
		if err := s.Set(c); err == nil {
			t.Errorf("failAt %d: the failure was swallowed", failAt)
		}
		if got, _ := inner.Get(ConnectionKey{AgentID: "a", Provider: "p", ConnectionID: "c"}); got != nil {
			t.Errorf("failAt %d: a record was stored", failAt)
		}
	}
}

func TestP5xConnStrictVaultRequirements(t *testing.T) {
	w, _ := NewLocalKeyWrapper(map[string][]byte{"k1": bytes.Repeat([]byte{6}, 32)}, "k1")
	enc := NewEncryptedConnectionStore(NewInMemoryConnectionStore(), w)
	full := func() TokenVaultOptions {
		return TokenVaultOptions{Store: enc, Replay: NewInMemoryPcactnReplayStore(100), IsRevoked: func(map[string]any) (bool, error) { return false, nil }, Audience: "aud", InsecureSkipPlanRootCheck: true}
	}
	if _, err := NewTokenVault(full()); err != nil {
		t.Fatalf("a full strict configuration: %v", err)
	}
	o := full()
	o.Store = NewInMemoryConnectionStore()
	_, err := NewTokenVault(o)
	if err == nil || err.Error() != "TokenVault strict mode requires an encrypting store" {
		t.Errorf("a plain store: %v", err)
	}
	o = full()
	o.Store = nil
	_, err = NewTokenVault(o)
	if err == nil || err.Error() != "TokenVault strict mode requires an encrypting store" {
		t.Errorf("nil store: %v", err)
	}
	o = full()
	o.Replay = nil
	_, err = NewTokenVault(o)
	if err == nil || err.Error() != "TokenVault strict mode requires replay" {
		t.Errorf("replay: %v", err)
	}
	o = full()
	o.IsRevoked = nil
	_, err = NewTokenVault(o)
	if err == nil || err.Error() != "TokenVault strict mode requires isRevoked" {
		t.Errorf("isRevoked: %v", err)
	}
	o = full()
	o.Audience = ""
	_, err = NewTokenVault(o)
	if err == nil || err.Error() != "TokenVault strict mode requires audience" {
		t.Errorf("audience: %v", err)
	}
	_, err = NewTokenVault(TokenVaultOptions{})
	if err == nil || err.Error() != "TokenVault strict mode requires an encrypting store, replay, isRevoked, audience" {
		t.Errorf("everything missing: %v", err)
	}
	f := false
	v, err := NewTokenVault(TokenVaultOptions{Strict: &f, Store: NewInMemoryConnectionStore(), InsecureSkipPlanRootCheck: true, ProxyHeaders: []string{"X-A"}})
	if err != nil {
		t.Fatal(err)
	}
	if v.maxProxy != 4*1024*1024 || v.leeway != 30000 || v.defaultLifetime != 300000 {
		t.Errorf("defaults %v %v %v", v.maxProxy, v.leeway, v.defaultLifetime)
	}
	if len(v.proxyHeaders) != 1 || v.proxyHeaders[0] != "x-a" || len(DefaultProxyHeaders) != 3 || DefaultProxyHeaders[0] != "content-type" {
		t.Errorf("proxy headers %v / %v", v.proxyHeaders, DefaultProxyHeaders)
	}
}

type p5xDelStore struct {
	ConnectionStore
	err error
}

func (s *p5xDelStore) Delete(ConnectionKey) error { return s.err }

func TestP5xConnDeleteConnectionFailuresAreRefusals(t *testing.T) {
	f := false
	v, err := NewTokenVault(TokenVaultOptions{Strict: &f, InsecureSkipPlanRootCheck: true, Store: &p5xDelStore{ConnectionStore: NewInMemoryConnectionStore(), err: errors.New("secret-detail")}})
	if err != nil {
		t.Fatal(err)
	}
	err = v.DeleteConnection("a", "p", nil)
	if ckCode(err) != "store_error" || strings.Contains(err.Error(), "secret-detail") {
		t.Errorf("a failing delete: %v", err)
	}
	own := newStoreError("own")
	v.o.Store = &p5xDelStore{ConnectionStore: NewInMemoryConnectionStore(), err: own}
	if err := v.DeleteConnection("a", "p", nil); err != error(own) {
		t.Errorf("a vault error passes through: %v", err)
	}
	v.o.Store = &p5xDelStore{ConnectionStore: NewInMemoryConnectionStore()}
	if err := v.DeleteConnection("a", "p", nil); err != nil {
		t.Errorf("a clean delete: %v", err)
	}
}

func TestP5xConnBearerReleaseReceiptFailureIsNotMasked(t *testing.T) {
	e := ckNew(t, TokenVaultOptions{InsecureBearerRelease: true, Receipts: &ReceiptOptions{SecretKey: []byte{1}}}, "use_connection", "oauth:google")
	e.put(t, float64(killFixNow)+3_600_000)
	p := e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	if r, err := e.v.GetConnectionToken(p, "google", nil, nil); err == nil || r != nil {
		t.Errorf("a receipt that cannot be signed must fail the release: %v %v", r, err)
	}
}

func TestP5xConnChainWithAnEmptyEndIsMalformed(t *testing.T) {
	e := ckNew(t, TokenVaultOptions{InsecureBearerRelease: true}, "use_connection", "oauth:google")
	e.put(t, float64(killFixNow)+3_600_000)
	p := e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	chain, _ := p["cap_chain"].([]any)
	if len(chain) == 0 {
		t.Fatal("no chain")
	}
	for name, ch := range map[string][]any{"nil root": {nil, chain[len(chain)-1]}, "nil leaf": {chain[0], nil}} {
		bad := map[string]any{}
		for k, v := range p {
			bad[k] = v
		}
		bad["cap_chain"] = ch
		_, err := e.v.GetConnectionToken(bad, "google", nil, nil)
		if err == nil || !strings.Contains(err.Error(), "PCActn capability chain is malformed") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
