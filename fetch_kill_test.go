package pca

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fetchKillNever struct{ t *testing.T }

func (n fetchKillNever) RoundTrip(*http.Request) (*http.Response, error) {
	n.t.Fatal("a refused request reached the next transport")
	return nil, nil
}

// The refusal response of the RoundTripper form is an HTTP/1.1 response.
func TestWithPCARoundTripperRefusalIsHTTP11(t *testing.T) {
	rt, err := WithPCARoundTripper(fetchTestOpts("null"), fetchKillNever{t})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "http://localhost/refunds", strings.NewReader(""))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 1 || resp.ProtoMinor != 1 || resp.Proto != "HTTP/1.1" || resp.StatusCode != 401 {
		t.Fatalf("%q %d.%d status %d", resp.Proto, resp.ProtoMajor, resp.ProtoMinor, resp.StatusCode)
	}
}

// An authorize-mode denial keeps its checks and decision in the refusal's verdict.
func TestWithPCAAuthorizeDenialKeepsChecksAndDecision(t *testing.T) {
	opts := RequirePCAOptions{Audience: "rs_fetch", Authorize: &AuthorizeOptions{Operation: func(*http.Request, []byte) (*Operation, error) {
		return &Operation{Verb: "read", Resource: "doc:1"}, nil
	}}, ResolveGrant: func(string) (map[string]any, error) { return nil, nil }}
	rt, err := WithPCARoundTripper(opts, fetchKillNever{t})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(httptest.NewRequest("POST", "http://localhost/x", strings.NewReader("{}")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	verdict, _ := body["verdict"].(map[string]any)
	if _, has := verdict["checks"]; !has || verdict["allow"] != false {
		t.Fatalf("verdict lost the checks: %s", raw)
	}
	if body["decision"] == "" || body["decision"] == nil || body["error"] == "" || body["error"] == "forbidden" {
		t.Fatalf("body: %s", raw)
	}
}
