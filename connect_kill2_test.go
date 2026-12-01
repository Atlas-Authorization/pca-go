package pca

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
)

// Kill tests for the token vault's authorize / release flow in connect.go, over a signed grant and PCActn from the shared fixtures.

type ckEnv struct {
	v      *TokenVault
	g      *killGrant
	holder string
	issuer string
	recs   []map[string]any
}

func ckNew(t *testing.T, o TokenVaultOptions, verb, resource string) *ckEnv {
	t.Helper()
	g := killFixGrant(t, killGrantPredicates(map[string]any{"verb": verb, "resource": resource}),
		killGrantCaveats(OAuthScopeCaveat("google", []string{"read", "write"})))
	strict := false
	o.Strict = &strict
	o.Store = NewInMemoryConnectionStore()
	o.InsecureSkipPlanRootCheck = true
	o.Now = func() float64 { return float64(killFixNow) }
	e := &ckEnv{g: g, holder: jsMemberString(g.Grant, "holder"), issuer: jsMemberString(g.Grant, "issuer")}
	if o.Receipts != nil {
		e.recs = []map[string]any{}
		if o.Receipts.Sink == nil && o.Receipts.SecretKey != nil && len(o.Receipts.SecretKey) == 32 {
			o.Receipts = &ReceiptOptions{SecretKey: o.Receipts.SecretKey, Sink: func(r map[string]any) error { e.recs = append(e.recs, r); return nil }}
		}
	}
	v, err := NewTokenVault(o)
	if err != nil {
		t.Fatal(err)
	}
	e.v = v
	return e
}

func (e *ckEnv) put(t *testing.T, expiresAt float64) *Connection {
	t.Helper()
	c, err := e.v.PutConnection(PutConnectionOptions{AgentID: e.holder, Provider: "google", AccessToken: "tok", ExpiresAt: expiresAt,
		Scopes: []string{"read", "write"}, AuthorityPrincipal: e.issuer})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (e *ckEnv) pcactn(t *testing.T, verb, resource string, params map[string]any) map[string]any {
	t.Helper()
	p, ok := vecJSON(killFixPCActn(t, e.g, killAction{Verb: verb, Resource: resource, Params: params})).(map[string]any)
	if !ok {
		t.Fatal("pcactn")
	}
	return p
}

func ckCode(err error) string {
	var ve *VaultError
	if errors.As(err, &ve) {
		return ve.Code
	}
	return ""
}

func TestConnKillEncryptedStoreDecryptsRefreshToken(t *testing.T) {
	w, err := NewLocalKeyWrapper(map[string][]byte{"k1": bytes.Repeat([]byte{3}, 32)}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	inner := NewInMemoryConnectionStore()
	s := NewEncryptedConnectionStore(inner, w)
	rt := "refresh-secret"
	c := &Connection{AgentID: "a", Provider: "p", ConnectionID: "c", AccessToken: "access-secret", RefreshToken: &rt, ExpiresAt: 5, Scopes: []string{"s"},
		Authority: ConnectionAuthority{Provider: "p", Principal: "who", Scopes: []string{"s"}}}
	if err := s.Set(c); err != nil {
		t.Fatal(err)
	}
	raw, _ := inner.Get(ConnectionKey{"a", "p", "c"})
	if raw == nil || raw.RefreshToken == nil || *raw.RefreshToken == rt {
		t.Fatalf("the stored refresh token is encrypted: %+v", raw)
	}
	got, err := s.Get(ConnectionKey{"a", "p", "c"})
	if err != nil || got == nil || got.AccessToken != "access-secret" || got.RefreshToken == nil || *got.RefreshToken != rt {
		t.Fatalf("both tokens decrypt on read: %+v %v", got, err)
	}
}

func TestConnKillExpiryLeeway(t *testing.T) {
	now := float64(killFixNow)
	// default leeway 30 s: a token with 10 s left needs a refresh it cannot have
	e := ckNew(t, TokenVaultOptions{InsecureBearerRelease: true}, "use_connection", "oauth:google")
	e.put(t, now+10_000)
	p := e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	if _, err := e.v.GetConnectionToken(p, "google", nil, nil); ckCode(err) != "expired_no_refresh" {
		t.Fatalf("default leeway: %v", err)
	}
	// a configured 5 s leeway releases it
	five := 5000.0
	e = ckNew(t, TokenVaultOptions{InsecureBearerRelease: true, ExpiryLeewayMs: &five}, "use_connection", "oauth:google")
	e.put(t, now+10_000)
	p = e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	if r, err := e.v.GetConnectionToken(p, "google", nil, nil); err != nil || r.AccessToken != "tok" {
		t.Fatalf("configured leeway: %v %v", r, err)
	}
	// a stored expiry that is not finite is expired
	e = ckNew(t, TokenVaultOptions{InsecureBearerRelease: true}, "use_connection", "oauth:google")
	c := CloneConnection(e.put(t, now+3_600_000))
	c.ExpiresAt = math.Inf(1)
	if err := e.v.o.Store.Set(c); err != nil {
		t.Fatal(err)
	}
	p = e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	if _, err := e.v.GetConnectionToken(p, "google", nil, nil); ckCode(err) != "expired_no_refresh" {
		t.Fatalf("infinite expiry: %v", err)
	}
	// a leeway that is not finite fails closed
	nan := math.NaN()
	e = ckNew(t, TokenVaultOptions{InsecureBearerRelease: true, ExpiryLeewayMs: &nan}, "use_connection", "oauth:google")
	e.put(t, now+3_600_000)
	p = e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	if _, err := e.v.GetConnectionToken(p, "google", nil, nil); ckCode(err) != "expired_no_refresh" {
		t.Fatalf("NaN leeway: %v", err)
	}
}

func TestConnKillReceiptWithoutSink(t *testing.T) {
	e := ckNew(t, TokenVaultOptions{InsecureBearerRelease: true, Receipts: &ReceiptOptions{SecretKey: bytes.Repeat([]byte{7}, 32)}}, "use_connection", "oauth:google")
	e.put(t, float64(killFixNow)+3_600_000)
	p := e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	// the receipt option without a sink must not call a nil sink
	e.v.o.Receipts = &ReceiptOptions{SecretKey: bytes.Repeat([]byte{7}, 32)}
	if r, err := e.v.GetConnectionToken(p, "google", nil, nil); err != nil || r.AccessToken != "tok" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestConnKillMalformedRoot(t *testing.T) {
	e := ckNew(t, TokenVaultOptions{InsecureBearerRelease: true}, "use_connection", "oauth:google")
	e.put(t, float64(killFixNow)+3_600_000)
	p := e.pcactn(t, "use_connection", "oauth:google", map[string]any{"a": "x"})
	chain, _ := p["cap_chain"].([]any)
	if len(chain) == 0 {
		t.Fatal("no chain")
	}
	bad := map[string]any{}
	for k, v := range p {
		bad[k] = v
	}
	bad["cap_chain"] = []any{"junk", chain[len(chain)-1]}
	_, err := e.v.GetConnectionToken(bad, "google", nil, nil)
	ckWant(t, err, "PCActn capability chain is malformed")
}

func ckProxyEnv(t *testing.T, o TokenVaultOptions, mn []string, extract func(map[string]any) (map[string]any, error)) (*ckEnv, map[string]any) {
	t.Helper()
	o.Actions = func(verb string) *ConnectAction {
		if verb != "fetch" {
			return nil
		}
		return &ConnectAction{Verb: "fetch", Confirmed: true, UpstreamProvider: "google", ScopesMin: mn, Extract: extract}
	}
	if o.ProxyFetch == nil {
		o.ProxyFetch = func(map[string]any) (map[string]any, error) {
			return map[string]any{"status": float64(200), "headers": map[string]any{}, "body": "ok"}, nil
		}
	}
	e := ckNew(t, o, "fetch", "api/*")
	e.put(t, float64(killFixNow)+3_600_000)
	return e, e.pcactn(t, "fetch", "api/1", map[string]any{"a": "x"})
}

func ckSame(map[string]any) (map[string]any, error) { return map[string]any{"a": "x"}, nil }

var ckReq = map[string]any{"method": "GET", "url": "https://api.example/x"}

func TestConnKillProxyScopesBeyondMinimum(t *testing.T) {
	e, p := ckProxyEnv(t, TokenVaultOptions{}, []string{"read"}, ckSame)
	_, err := e.v.ProxyCallScopes(p, ckReq, "google", nil, []string{"read", "write"})
	var ve *VaultError
	if !errors.As(err, &ve) || ve.Code != "scope_exceeded" || len(ve.Missing) != 1 || ve.Missing[0] != "write" {
		t.Fatalf("a scope beyond the action minimum: %v", err)
	}
	if _, err := e.v.ProxyCallScopes(p, ckReq, "google", nil, []string{"read"}); err != nil {
		t.Fatalf("the minimum itself: %v", err)
	}
}

func TestConnKillProxyExtractorFaults(t *testing.T) {
	generic := "the outbound request could not be mapped to the action parameters"
	for name, ex := range map[string]func(map[string]any) (map[string]any, error){
		"plain error": func(map[string]any) (map[string]any, error) { return nil, errors.New("boom") },
		"other code":  func(map[string]any) (map[string]any, error) { return nil, vaultErr("X", "other", "other message") },
	} {
		e, p := ckProxyEnv(t, TokenVaultOptions{}, []string{"read"}, ex)
		_, err := e.v.ProxyCall(p, ckReq, "google", nil)
		if err == nil || err.Error() != generic || ckCode(err) != "request_mismatch" {
			t.Errorf("%s: %v", name, err)
		}
	}
	e, p := ckProxyEnv(t, TokenVaultOptions{}, []string{"read"}, func(map[string]any) (map[string]any, error) {
		return nil, vaultErr("RequestMismatchError", "request_mismatch", "custom message")
	})
	if _, err := e.v.ProxyCall(p, ckReq, "google", nil); err == nil || err.Error() != "custom message" {
		t.Errorf("a request mismatch passes through: %v", err)
	}
}

func TestConnKillProxyReceipts(t *testing.T) {
	var fetched map[string]any
	status := any(float64(200))
	fetch := func(req map[string]any) (map[string]any, error) {
		fetched = req
		r := map[string]any{"headers": map[string]any{}, "body": "ok"}
		if status != nil {
			r["status"] = status
		}
		return r, nil
	}
	e, p := ckProxyEnv(t, TokenVaultOptions{ProxyFetch: fetch, Receipts: &ReceiptOptions{SecretKey: bytes.Repeat([]byte{9}, 32)}}, []string{"read"}, ckSame)
	if _, err := e.v.ProxyCall(p, ckReq, "google", nil); err != nil {
		t.Fatal(err)
	}
	if fetched == nil || len(e.recs) != 1 {
		t.Fatalf("fetched %v receipts %d", fetched, len(e.recs))
	}
	want, err := OutboundRequestDigest("GET", "https://api.example/x", map[string]string{}, nil)
	if err != nil || e.recs[0]["request_digest"] != want {
		t.Errorf("a request with no body digests as no body: %v want %v", e.recs[0]["request_digest"], want)
	}
	mx := float64(replayMaxSafe)
	for name, c := range map[string]struct {
		status any
		kept   bool
	}{
		"integer":  {float64(200), true},
		"max safe": {mx, true},
		"too big":  {mx * 2, false},
		"fraction": {200.5, false},
		"nan":      {math.NaN(), false},
		"inf":      {math.Inf(1), false},
		"absent":   {nil, false},
	} {
		status = c.status
		e.recs = e.recs[:0]
		if _, err := e.v.ProxyCall(p, ckReq, "google", nil); err != nil || len(e.recs) != 1 {
			t.Fatalf("%s: %v %d", name, err, len(e.recs))
		}
		f, ok := jsNum(e.recs[0]["http_status"])
		if ok != c.kept || (ok && f != jsF(c.status)) {
			t.Errorf("%s: receipt status %v (%v)", name, e.recs[0]["http_status"], ok)
		}
	}
}

func TestConnKillProxyReceiptFailureIsNotMasked(t *testing.T) {
	fetch := func(map[string]any) (map[string]any, error) { return nil, errors.New("down") }
	e, p := ckProxyEnv(t, TokenVaultOptions{ProxyFetch: fetch, Receipts: &ReceiptOptions{SecretKey: []byte{1}}}, []string{"read"}, ckSame)
	_, err := e.v.ProxyCall(p, ckReq, "google", nil)
	if err == nil || ckCode(err) == "proxy_failed" || strings.Contains(err.Error(), "outbound call failed") {
		t.Fatalf("a receipt that cannot be signed is the error, not proxy_failed: %v", err)
	}
}
