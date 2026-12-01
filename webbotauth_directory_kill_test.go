package pca

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func l2dDirFixture(t *testing.T) (*KeyPair, map[string]any, string) {
	t.Helper()
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := b64.DecodeString(kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := WebBotAuthBuildKeyDirectory([]any{map[string]any{"publicKey": pub}})
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	if err := agentcardStringify(&sb, dir); err != nil {
		t.Fatal(err)
	}
	return kp, dir, sb.String()
}

func l2dVerifyReason(t *testing.T, input map[string]any) string {
	t.Helper()
	out := WebBotAuthVerifyDirectory(input)
	if out == nil || out["valid"] != false {
		t.Fatalf("expected a fail-closed result, got %#v", out)
	}
	r, _ := out["reason"].(string)
	return r
}

func l2dVerifyInput(body, sigInput string, extra map[string]any) map[string]any {
	in := map[string]any{
		"authority": "example.com", "body": body,
		"headers": map[string]any{"signature-input": sigInput, "signature": "sig1=:AAAA:"},
	}
	for k, v := range extra {
		in[k] = v
	}
	return in
}

func TestL2dBuildKeyDirectoryRefusals(t *testing.T) {
	if _, err := WebBotAuthBuildKeyDirectory([]any{"x"}); err == nil || err.Error() != "a directory key input must be an object" {
		t.Fatalf("got %v", err)
	}
	if _, err := WebBotAuthBuildKeyDirectory([]any{map[string]any{"publicKey": "str"}}); err == nil || err.Error() != "publicKey must be bytes" {
		t.Fatalf("got %v", err)
	}
}

func TestL2dDirectoryHandlerRefusesUnserializableKey(t *testing.T) {
	_, err := WebBotAuthDirectoryHandler([]any{map[string]any{"publicKey": make([]byte, 32), "use": make(chan int)}})
	if err == nil {
		t.Fatal("an unserializable member must refuse")
	}
}

func TestL2dSignDirectoryRefusals(t *testing.T) {
	kp, dir, _ := l2dDirFixture(t)
	base := func(keys []any, d any) map[string]any {
		return map[string]any{"keys": keys, "authority": "example.com", "directory": d, "created": float64(1000)}
	}
	if _, err := WebBotAuthSignDirectory(base([]any{123}, dir)); err == nil ||
		err.Error() != "the signing key must be a KeyPair, a 32-byte seed or {secretKey: seed}" {
		t.Fatalf("bad signing key: %v", err)
	}
	if _, err := WebBotAuthSignDirectory(base([]any{kp}, map[string]any{"keys": []any{nil}})); err == nil ||
		err.Error() != "Cannot read properties of null (reading 'x')" {
		t.Fatalf("null directory key: %v", err)
	}
	dm := dir["keys"].([]any)
	withNil := map[string]any{"keys": []any{dm[0], nil}}
	if _, err := WebBotAuthSignDirectory(base([]any{kp}, withNil)); err != nil {
		t.Fatalf("the search stops at the matching key: %v", err)
	}
}

func TestL2dVerifyDirectoryFailClosedReasons(t *testing.T) {
	_, _, body := l2dDirFixture(t)
	const pre = "verification failed (fail closed): "
	if got := l2dVerifyReason(t, map[string]any{"body": body}); got !=
		pre+"Cannot read properties of undefined (reading 'signature-input')" {
		t.Fatalf("no headers: %q", got)
	}
	in := l2dVerifyInput(body, "x", nil)
	in["headers"] = map[string]any{"signature-input": float64(5), "signature": "x"}
	if got := l2dVerifyReason(t, in); got != pre+"sigInput.split is not a function" {
		t.Fatalf("non-string header: %q", got)
	}
	in = l2dVerifyInput(body, "x", nil)
	delete(in, "body")
	if got := l2dVerifyReason(t, in); got != pre+"directory has no keys" {
		t.Fatalf("no body: %q", got)
	}
	for _, k := range []string{"now", "clockSkewSec", "maxLifetimeSec"} {
		in = l2dVerifyInput(body, "x", map[string]any{k: "x"})
		if got := l2dVerifyReason(t, in); got != pre+k+" must be a number" {
			t.Fatalf("%s: %q", k, got)
		}
	}
}

func TestL2dVerifyDirectoryEntryReasons(t *testing.T) {
	_, _, body := l2dDirFixture(t)
	tag := `;tag="` + WebBotAuthDirectorySignatureTag + `"`
	pfx := `sig1=("@authority";req)`
	now := map[string]any{"now": float64(1)}
	cases := []struct{ name, entry, want string }{
		{"duplicate", pfx + ";created=1;created=2;expires=3;keyid=\"k\"" + tag, "duplicate signature parameter"},
		{"absent created and expires", pfx + tag, "created and expires are required"},
		{"absent keyid", pfx + ";created=1;expires=2" + tag, "missing keyid"},
		{"unquoted keyid", pfx + ";created=1;expires=2;keyid=5" + tag, "missing keyid"},
	}
	for _, c := range cases {
		if got := l2dVerifyReason(t, l2dVerifyInput(body, c.entry, now)); got != c.want {
			t.Fatalf("%s: %q", c.name, got)
		}
	}
}

func TestL2dFetchDefaultSendsHeadersAndReadsBody(t *testing.T) {
	var accept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Accept")
		w.Write([]byte("hello"))
	}))
	defer srv.Close()
	res, err := wbaDefaultFetch(srv.URL, map[string]any{"headers": map[string]any{"accept": "x/y"}})
	if err != nil || res == nil {
		t.Fatalf("got %v %v", res, err)
	}
	if res.Status != 200 || res.Body != "hello" || accept != "x/y" {
		t.Fatalf("status %d body %q accept %q", res.Status, res.Body, accept)
	}
}

func TestL2dFetchDefaultRefusals(t *testing.T) {
	if res, err := wbaDefaultFetch("http://example.com/\x01", nil); err == nil || res != nil {
		t.Fatalf("a malformed URL must refuse: %v %v", res, err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	if res, err := wbaDefaultFetch(url, nil); err == nil || res != nil {
		t.Fatalf("a refused connection must error: %v %v", res, err)
	}
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		w.Write([]byte("followed"))
	}))
	defer redirecting.Close()
	if res, err := wbaDefaultFetch(redirecting.URL, nil); err == nil {
		t.Fatalf("a redirect must be refused, got %#v", res)
	}
}

func TestL2dFetchDefaultBodyLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("a", 65536*3+4+10)))
	}))
	defer srv.Close()
	res, err := wbaDefaultFetch(srv.URL, nil)
	if err != nil || len(res.Body) != 65536*3+4 {
		t.Fatalf("default limit: %v %d", err, len(res.Body))
	}
	res, err = wbaDefaultFetch(srv.URL, map[string]any{"maxBytes": float64(10)})
	if err != nil || len(res.Body) != 34 {
		t.Fatalf("maxBytes 10: %v %d", err, len(res.Body))
	}
}

func l2dHangingServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
}

func l2dTimedFetch(t *testing.T, opts map[string]any) time.Duration {
	t.Helper()
	srv := l2dHangingServer()
	defer srv.Close()
	done := make(chan error, 1)
	start := time.Now()
	go func() { _, err := wbaDefaultFetch(srv.URL, opts); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a hanging server must time out")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the fetch never timed out")
	}
	return time.Since(start)
}

func TestL2dFetchDefaultHonoursTimeoutMs(t *testing.T) {
	if d := l2dTimedFetch(t, map[string]any{"timeoutMs": float64(100)}); d > 4*time.Second {
		t.Fatalf("timeoutMs ignored: %v", d)
	}
}

func TestL2dFetchDefaultTimeoutIsFiveSeconds(t *testing.T) {
	if d := l2dTimedFetch(t, nil); d < 4500*time.Millisecond {
		t.Fatalf("default timeout too short: %v", d)
	}
}

func TestL2dFetchKeyDirectoryOptions(t *testing.T) {
	_, _, body := l2dDirFixture(t)
	padded := body + strings.Repeat(" ", 65536-len(body))
	calls := 0
	fetch := WebBotAuthFetchFunc(func(url string, opts map[string]any) (*WebBotAuthFetchResponse, error) {
		calls++
		return &WebBotAuthFetchResponse{Status: 200, Body: padded,
			Headers: map[string]string{"content-type": WebBotAuthDirectoryContentType}}, nil
	})
	u := "https://example.com" + WebBotAuthWellKnownDirectoryPath
	if d, err := WebBotAuthFetchKeyDirectory(u, map[string]any{"fetch": fetch}); err != nil || d == nil {
		t.Fatalf("a body of exactly the default limit is accepted: %v", err)
	}
	if _, err := WebBotAuthFetchKeyDirectory(u, map[string]any{"fetch": fetch, "maxBytes": "x"}); err == nil || err.Error() != "maxBytes must be a number" {
		t.Fatalf("maxBytes: %v", err)
	}
	if _, err := WebBotAuthFetchKeyDirectory(u, map[string]any{"fetch": fetch, "timeoutMs": "x"}); err == nil || err.Error() != "timeoutMs must be a number" {
		t.Fatalf("timeoutMs: %v", err)
	}
	if calls != 1 {
		t.Fatalf("a refused option must not fetch: %d calls", calls)
	}
}
