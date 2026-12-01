package pca

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestN1uWbaDirectoryHandlerRefusesABadKey(t *testing.T) {
	if h, err := WebBotAuthDirectoryHandler([]any{"x"}); err == nil || h != nil || err.Error() != "a directory key input must be an object" {
		t.Fatalf("got handler %t, %v", h != nil, err)
	}
}

func TestN1uWbaSignDirectoryOptionAndDirectoryRefusals(t *testing.T) {
	kp, dir, _ := l2dDirFixture(t)
	in := map[string]any{"keys": []any{kp}, "authority": "example.com", "directory": dir, "created": float64(1000), "expiresInSec": "x"}
	if _, err := WebBotAuthSignDirectory(in); err == nil || err.Error() != "expiresInSec must be a number" {
		t.Fatalf("expiresInSec: %v", err)
	}
	in["expiresInSec"] = float64(60)
	in["directory"] = map[string]any{}
	if _, err := WebBotAuthSignDirectory(in); err == nil || err.Error() != "input.directory.keys.some is not a function" {
		t.Fatalf("directory without keys: %v", err)
	}
}

func TestN1uWbaVerifyDirectoryContinuesPastABadEntry(t *testing.T) {
	_, _, body := l2dDirFixture(t)
	tag := `;tag="` + WebBotAuthDirectorySignatureTag + `"`
	wrongTag := `sig2=("@authority";req);created=1;expires=2;keyid="k";tag="x"`
	now := map[string]any{"now": float64(1)}
	for name, first := range map[string]string{
		"unsupported alg": `sig1=("@authority";req);created=1;expires=2;keyid="k";alg="ed448"` + tag,
		"lifetime":        `sig1=("@authority";req);created=1;expires=100000;keyid="k"` + tag,
	} {
		in := l2dVerifyInput(body, first+", "+wrongTag, now)
		if got := l2dVerifyReason(t, in); got != "wrong tag" {
			t.Errorf("%s then a later entry: %q", name, got)
		}
	}
}

func TestN1uWbaVerifyDirectoryKeyOutsideValidityWindow(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := b64.DecodeString(kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := WebBotAuthBuildKeyDirectory([]any{map[string]any{"publicKey": pub, "nbf": float64(10)}})
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	if err := agentcardStringify(&sb, dir); err != nil {
		t.Fatal(err)
	}
	entry := `sig1=("@authority";req);created=1;expires=100;keyid="` + wbaThumbprintOfX(kp.Public) + `";tag="` + WebBotAuthDirectorySignatureTag + `"`
	got := l2dVerifyReason(t, l2dVerifyInput(sb.String(), entry, map[string]any{"now": float64(1)}))
	if got != "directory key is outside its validity window" {
		t.Fatalf("got %q", got)
	}
}

func n1uFetchLen(t *testing.T, srvBody int, opts map[string]any) int {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("a", srvBody)))
	}))
	defer srv.Close()
	res, err := wbaDefaultFetch(srv.URL, opts)
	if err != nil || res == nil {
		t.Fatalf("fetch: %v %v", res, err)
	}
	return len(res.Body)
}

func TestN1uWbaFetchDefaultMaxBytesBounds(t *testing.T) {
	const def = 65536*3 + 4
	for _, c := range []struct {
		name string
		m    float64
		want int
	}{
		{"zero", 0, 4},
		{"negative is ignored", -1, def},
		{"2^39", float64(1 << 39), def + 10},
		{"2^40 is ignored", float64(1 << 40), def},
	} {
		if got := n1uFetchLen(t, def+10, map[string]any{"maxBytes": c.m}); got != c.want {
			t.Errorf("%s: body %d, want %d", c.name, got, c.want)
		}
	}
}

func TestN1uWbaFetchDefaultKeepsHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "abc")
		w.Write([]byte("x"))
	}))
	defer srv.Close()
	res, err := wbaDefaultFetch(srv.URL, nil)
	if err != nil || res.Headers["x-test"] != "abc" {
		t.Fatalf("got %v %v", res, err)
	}
}

func TestN1uWbaFetchDefaultTruncatedBodyIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello"))
		conn.Close()
	}))
	defer srv.Close()
	if res, err := wbaDefaultFetch(srv.URL, nil); err == nil || res != nil {
		t.Fatalf("a truncated body must error: %v %v", res, err)
	}
}

func TestN1uWbaFetchKeyDirectoryPassesDefaultsAndRefusesCredentials(t *testing.T) {
	var seen map[string]any
	calls := 0
	fetch := WebBotAuthFetchFunc(func(url string, opts map[string]any) (*WebBotAuthFetchResponse, error) {
		calls++
		seen = opts
		return &WebBotAuthFetchResponse{Status: 500}, nil
	})
	u := "https://example.com" + WebBotAuthWellKnownDirectoryPath
	if _, err := WebBotAuthFetchKeyDirectory(u, map[string]any{"fetch": fetch}); err == nil {
		t.Fatal("status 500 must refuse")
	}
	if seen["timeoutMs"] != float64(5000) || seen["maxBytes"] != float64(65536) {
		t.Fatalf("defaults: %v", seen)
	}
	calls = 0
	if _, err := WebBotAuthFetchKeyDirectory("https://user@example.com/x", map[string]any{"fetch": fetch}); err == nil ||
		err.Error() != "a URL with credentials is not supported" || calls != 0 {
		t.Fatalf("credentials: %v (%d fetches)", err, calls)
	}
}
