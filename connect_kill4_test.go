package pca

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
)

func TestN6sConnGrantedScopesNullLeaf(t *testing.T) {
	scopes, granted, err := GrantedOAuthScopes([]any{nil}, "google")
	if scopes != nil || granted || err == nil {
		t.Fatalf("a null leaf: %v %v %v", scopes, granted, err)
	}
}

func TestN6sConnCloneIsDeep(t *testing.T) {
	rt := "refresh"
	c := &Connection{Scopes: []string{"s"}, RefreshToken: &rt, Authority: ConnectionAuthority{Scopes: []string{"a"}}}
	cl := CloneConnection(c)
	cl.Authority.Scopes[0] = "changed"
	*cl.RefreshToken = "changed"
	if c.Authority.Scopes[0] != "a" {
		t.Error("the clone shares the authority scopes")
	}
	if *c.RefreshToken != "refresh" {
		t.Error("the clone shares the refresh token")
	}
}

func TestN6sConnEncodingBoundaries(t *testing.T) {
	if got := connPctEncode("~ a\x7f", ""); got != "~%20a%7F" {
		t.Errorf("connPctEncode: %q", got)
	}
	for c, want := range map[byte]int{'f': 15, 'a': 10, 'F': 15, 'A': 10, '9': 9, '0': 0, 'g': -1, 'G': -1} {
		if got := connHexVal(c); got != want {
			t.Errorf("connHexVal(%q) = %d, want %d", c, got, want)
		}
	}
	if got := connPctDecodeBytes("%ff%fF"); !bytes.Equal(got, []byte{0xff, 0xff}) {
		t.Errorf("connPctDecodeBytes: %x", got)
	}
	// a real U+FFFD next to an invalid byte is one rune, not three
	if got := connPctDecodeLoose("%EF%BF%BD%FF"); got != "��" {
		t.Errorf("connPctDecodeLoose: %q", got)
	}
}

func TestN6sConnRedactSkipsEmptySecret(t *testing.T) {
	if got := connRedact("abc", []string{"", "b"}); got != "a[redacted]c" {
		t.Errorf("connRedact: %q", got)
	}
}

func TestN6sConnExtractorQueryAndBodyEdges(t *testing.T) {
	q := ckExtractor(t, map[string]any{"method": "GET", "url": "https://h.example/a", "query": []any{1.0, "x"}})
	_, err := q(map[string]any{"method": "GET", "url": "https://h.example/a?=1"})
	ckWant(t, err, "query key '' is not allowed")
	_, err = q(map[string]any{"method": "GET", "url": "https://h.example/a?x=1&x=2"})
	ckWant(t, err, "query key 'x' is repeated")
	// a null headers member is no headers
	if got, err := q(map[string]any{"method": "GET", "url": "https://h.example/a?x=1", "headers": nil}); err != nil || got["x"] != "1" {
		t.Errorf("null headers: %v %v", got, err)
	}
	js := ckExtractor(t, map[string]any{"method": "POST", "url": "https://h.example/a", "body": "json"})
	hdr := map[string]any{"content-type": "application/json"}
	_, err = js(map[string]any{"method": "POST", "url": "https://h.example/a", "headers": hdr, "body": ""})
	ckWant(t, err, "the body is missing")
	_, err = js(map[string]any{"method": "POST", "url": "https://h.example/a", "headers": hdr})
	ckWant(t, err, "the body is missing")
}

func TestN6sConnRefreshRedactsExtraParamValues(t *testing.T) {
	fetch := func(string, map[string]any) (*ConnectResponse, error) { return nil, errors.New("failed: sekret-extra here") }
	cfg := &ProviderConfig{TokenEndpoint: "https://t.example/token", ClientID: "cid", ExtraParams: [][2]string{{"audience", "sekret-extra"}}}
	_, err := RefreshConnection(&Connection{Provider: "p", AccessToken: "at"}, cfg, "rt", nil, fetch, 1, 1)
	if err == nil || strings.Contains(err.Error(), "sekret-extra") || !strings.Contains(err.Error(), "failed: [redacted] here") {
		t.Fatalf("the extra value reached the error: %v", err)
	}
}

func TestN6sConnPutConnectionRefusesNonFiniteExpiry(t *testing.T) {
	e := ckNew(t, TokenVaultOptions{}, "use_connection", "oauth:google")
	for _, x := range map[string]float64{"nan": math.NaN(), "+inf": math.Inf(1), "-inf": math.Inf(-1)} {
		_, err := e.v.PutConnection(PutConnectionOptions{AgentID: e.holder, Provider: "google", AccessToken: "t", ExpiresAt: x,
			Scopes: []string{"read"}, AuthorityPrincipal: e.issuer})
		ckWant(t, err, "putConnection: expiresAt must be a finite number")
	}
}

func TestN6sConnResourceForIsHonoured(t *testing.T) {
	e := ckNew(t, TokenVaultOptions{InsecureBearerRelease: true, ResourceFor: func(p, _ string) string { return "acct:" + p }}, "use_connection", "acct:google")
	e.put(t, float64(killFixNow)+3_600_000)
	p := e.pcactn(t, "use_connection", "acct:google", map[string]any{"a": "x"})
	if r, err := e.v.GetConnectionToken(p, "google", nil, nil); err != nil || r.AccessToken != "tok" {
		t.Fatalf("a configured resource mapping: %v %v", r, err)
	}
}

func n6sProxyBody(t *testing.T, body any) error {
	t.Helper()
	fetch := func(map[string]any) (map[string]any, error) {
		return map[string]any{"status": float64(200), "headers": map[string]any{}, "body": body}, nil
	}
	e, p := ckProxyEnv(t, TokenVaultOptions{ProxyFetch: fetch}, []string{"read"}, ckSame)
	_, err := e.v.ProxyCall(p, ckReq, "google", nil)
	return err
}

func TestN6sConnProxyResponseLimit(t *testing.T) {
	const limit = 4 * 1024 * 1024
	if err := n6sProxyBody(t, strings.Repeat("x", limit)); err != nil {
		t.Errorf("a body at the limit: %v", err)
	}
	if err := n6sProxyBody(t, strings.Repeat("x", limit+1)); ckCode(err) != "proxy_failed" {
		t.Errorf("a body one byte over the limit: %v", err)
	}
	if err := n6sProxyBody(t, 5.0); ckCode(err) != "proxy_failed" {
		t.Errorf("a body that is not text is unmeasurable: %v", err)
	}
}

type n6sFlakyStore struct {
	inner   *InMemoryConnectionStore
	failGet bool
	failSet bool
}

func (s *n6sFlakyStore) Get(k ConnectionKey) (*Connection, error) {
	if s.failGet {
		return nil, errors.New("down")
	}
	return s.inner.Get(k)
}

func (s *n6sFlakyStore) Set(c *Connection) error {
	if s.failSet {
		return errors.New("down")
	}
	return s.inner.Set(c)
}

func (s *n6sFlakyStore) Delete(k ConnectionKey) error { return s.inner.Delete(k) }

func TestN6sConnStoreFailuresAreRefusals(t *testing.T) {
	e := ckNew(t, TokenVaultOptions{InsecureBearerRelease: true}, "use_connection", "oauth:google")
	e.put(t, float64(killFixNow)+3_600_000)
	p := e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	fl := &n6sFlakyStore{inner: e.v.o.Store.(*InMemoryConnectionStore)}
	e.v.o.Store = fl
	fl.failGet = true
	if _, err := e.v.GetConnectionToken(p, "google", nil, nil); ckCode(err) != "store_error" {
		t.Errorf("a failing read: %v", err)
	}
	fl.failGet = false
	fl.failSet = true
	if _, err := e.v.GetConnectionToken(p, "google", nil, nil); ckCode(err) != "store_error" {
		t.Errorf("a failing use record: %v", err)
	}
	_, err := e.v.PutConnection(PutConnectionOptions{AgentID: e.holder, Provider: "google", AccessToken: "t", ExpiresAt: 1e15,
		Scopes: []string{"read"}, AuthorityPrincipal: e.issuer})
	if ckCode(err) != "store_error" {
		t.Errorf("a failing write: %v", err)
	}
}

func TestN6sConnRejectedPCActnReportsItsReason(t *testing.T) {
	e := ckNew(t, TokenVaultOptions{InsecureBearerRelease: true}, "use_connection", "oauth:google")
	e.put(t, float64(killFixNow)+3_600_000)
	p := e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	p["sig"] = "x"
	_, err := e.v.GetConnectionToken(p, "google", nil, nil)
	if ckCode(err) != "not_authorized" || !strings.HasPrefix(err.Error(), "PCActn verification failed: ") || err.Error() == "PCActn verification failed: rejected" {
		t.Fatalf("a rejected PCActn: %v", err)
	}
}

func TestN6sConnExpiredWithoutRefreshReleasesNothing(t *testing.T) {
	v := &TokenVault{leeway: 30_000}
	a := &connAuthorized{provider: "p", connectionID: "c", now: 1_000_000, connection: &Connection{ExpiresAt: 1_000_000}}
	tok, refreshed, err := v.freshToken(a)
	if tok != nil || refreshed || ckCode(err) != "expired_no_refresh" {
		t.Fatalf("%v %v %v", tok, refreshed, err)
	}
}

type n6sFixedStore struct{ rec *Connection }

func (s *n6sFixedStore) Get(ConnectionKey) (*Connection, error) { return CloneConnection(s.rec), nil }
func (s *n6sFixedStore) Set(*Connection) error                  { return nil }
func (s *n6sFixedStore) Delete(ConnectionKey) error             { return nil }

// a record the store returns for another key is refused, even though it decrypts under its own key
func TestN6sConnEncryptedStoreRefusesForeignRecord(t *testing.T) {
	w, err := NewLocalKeyWrapper(map[string][]byte{"k1": bytes.Repeat([]byte{9}, 32)}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	inner := NewInMemoryConnectionStore()
	if err := NewEncryptedConnectionStore(inner, w).Set(&Connection{AgentID: "a", Provider: "p", ConnectionID: "c", AccessToken: "tok", ExpiresAt: 5,
		Authority: ConnectionAuthority{Provider: "p", Principal: "who"}}); err != nil {
		t.Fatal(err)
	}
	raw, _ := inner.Get(ConnectionKey{"a", "p", "c"})
	s := NewEncryptedConnectionStore(&n6sFixedStore{rec: raw}, w)
	if got, err := s.Get(ConnectionKey{"a", "p", "c"}); err != nil || got == nil || got.AccessToken != "tok" {
		t.Fatalf("its own key: %v %v", got, err)
	}
	if got, err := s.Get(ConnectionKey{"b", "p", "c"}); got != nil || ckCode(err) != "store_error" {
		t.Errorf("another key: %v %v", got, err)
	}
}
