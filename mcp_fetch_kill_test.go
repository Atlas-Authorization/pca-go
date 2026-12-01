package pca

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type mcpKillRT func(*http.Request) (*http.Response, error)

func (f mcpKillRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type mcpKillBody struct {
	io.Reader
	closed *bool
}

func (b mcpKillBody) Close() error { *b.closed = true; return nil }

type mcpKillErrReader struct{}

func (mcpKillErrReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func mcpKillAgent(t *testing.T, aud string) *FacadeAgent {
	t.Helper()
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Goal: "refunds", Permissions: map[string][]string{"stripe": {"refund"}}, Limits: map[string]string{"refund": "$500/day"}, Aud: aud})
	if err != nil {
		t.Fatal(err)
	}
	return ag
}

func mcpKillMapping(args *map[string]any) AdapterToolMapping {
	return func(tool string, a map[string]any) (string, string, bool) {
		if args != nil {
			*args = a
		}
		return "stripe.refund", "charge:1", true
	}
}

const mcpKillCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","arguments":{"chargeId":"ch_1"}}}`

func mcpKillPost(rt http.RoundTripper, body string) (*http.Response, error) {
	req, _ := http.NewRequest("POST", "http://x/mcp", strings.NewReader(body))
	return rt.RoundTrip(req)
}

func mcpKillResp(h http.Header, body io.ReadCloser) mcpKillRT {
	return func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: h, Body: body}, nil
	}
}

// mcp_fetch.go McpPcaFetch: the agent and the mapping are each required.
func TestMcpPcaFetchRequiresBoth(t *testing.T) {
	if _, err := McpPcaFetch(nil, mcpKillMapping(nil), "", nil); err == nil {
		t.Fatal("a nil agent must be refused")
	}
	if _, err := McpPcaFetch(mcpKillAgent(t, "a"), nil, "", nil); err == nil {
		t.Fatal("a nil mapping must be refused")
	}
}

// mcp_fetch.go: a tools/call without arguments reaches the mapping and the proof as an empty object (not as no params).
func TestMcpPcaFetchMissingArgumentsIsEmptyObject(t *testing.T) {
	var got map[string]any
	seen := &mcpFetchSeen{}
	rt, _ := McpPcaFetch(mcpKillAgent(t, "a"), mcpKillMapping(&got), "", seen)
	mcpFetchPost(t, rt, `{"method":"tools/call","params":{"name":"refund"}}`)
	if got == nil {
		t.Fatal("the mapping must receive an empty object")
	}
	raw, _ := DecodePCAHeader(seen.headers[0].Get(PCAHeader))
	p, err := ParsePCActn(raw)
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := ParamsDigest(map[string]any{}); p["action"].(map[string]any)["params_digest"] != want {
		t.Fatalf("params digest %v want %v", p["action"].(map[string]any)["params_digest"], want)
	}
}

// mcp_fetch.go RoundTrip: an agent that cannot act (no audience) fails the request instead of sending it.
func TestMcpPcaFetchActErrorFailsRequest(t *testing.T) {
	sent := false
	next := mcpKillRT(func(*http.Request) (*http.Response, error) { sent = true; return nil, errors.New("must not be sent") })
	rt, _ := McpPcaFetch(mcpKillAgent(t, ""), mcpKillMapping(nil), "", next)
	if res, err := mcpKillPost(rt, mcpKillCall); err == nil || sent {
		t.Fatalf("res=%v err=%v sent=%v", res, err, sent)
	}
}

// mcp_fetch.go RoundTrip: a JSON result is recorded by its bytes, a stream by its origin; the JSON body is closed and restored.
func TestMcpPcaFetchRecordsResult(t *testing.T) {
	record := func(h http.Header, body string, closed *bool) (string, []byte) {
		ag := mcpKillAgent(t, "a")
		rt, _ := McpPcaFetch(ag, mcpKillMapping(nil), "", mcpKillResp(h, mcpKillBody{strings.NewReader(body), closed}))
		res, err := mcpKillPost(rt, mcpKillCall)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		rs := ag.Provenance.Receipts()
		return rs[len(rs)-1]["content_digest"].(string), b
	}
	var jsonClosed, streamClosed bool
	jd, jb := record(http.Header{"Content-Type": {"application/json"}}, `{"ok":1}`, &jsonClosed)
	if want, _ := HashCanonical(`{"ok":1}`); jd != want || string(jb) != `{"ok":1}` {
		t.Fatalf("json: %q %q", jd, jb)
	}
	if !jsonClosed {
		t.Fatal("the original JSON body must be closed after reading")
	}
	sd, sb := record(http.Header{"Content-Type": {"Text/Event-Stream"}}, "data: x\n\n", &streamClosed)
	want, _ := HashCanonical(provTextOf(map[string]any{"tool": "refund", "stream": "http://x/mcp"}))
	if sd != want || string(sb) != "data: x\n\n" {
		t.Fatalf("stream: %q %q", sd, sb)
	}
}

// mcp_fetch.go RoundTrip: a body that cannot be read, or a result that cannot be recorded, fails the call.
func TestMcpPcaFetchResultErrors(t *testing.T) {
	var c bool
	rt, _ := McpPcaFetch(mcpKillAgent(t, "a"), mcpKillMapping(nil), "", mcpKillResp(http.Header{}, mcpKillBody{mcpKillErrReader{}, &c}))
	if _, err := mcpKillPost(rt, mcpKillCall); err == nil {
		t.Fatal("an unreadable body must fail")
	}
	rt2, _ := McpPcaFetch(mcpKillAgent(t, "a"), mcpKillMapping(nil), "", mcpKillResp(http.Header{}, mcpKillBody{strings.NewReader("\xed\xa0\x80"), &c}))
	if _, err := mcpKillPost(rt2, mcpKillCall); err == nil {
		t.Fatal("a result with no canonical form must fail")
	}
}
