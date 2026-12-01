package pca

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestP3xMcpToolCallOfNeedsMethodToolsCall(t *testing.T) {
	if c := mcpToolCallOf([]byte(`{"method":"tools/list","params":{"name":"x"}}`)); c != nil {
		t.Fatalf("tools/list is not a tool call: %+v", c)
	}
	if c := mcpToolCallOf([]byte(`not json`)); c != nil {
		t.Fatalf("garbage: %+v", c)
	}
	if c := mcpToolCallOf([]byte(mcpKillCall)); c == nil || c.name != "refund" || c.args["chargeId"] != "ch_1" {
		t.Fatalf("control: %+v", c)
	}
}

// the request handed to the next transport carries a readable body and a working GetBody (the original was consumed).
func TestP3xMcpFetchRestoresTheBody(t *testing.T) {
	for name, body := range map[string]string{"passthrough": `{"jsonrpc":"2.0","method":"ping"}`, "tool call": mcpKillCall} {
		var got, again string
		next := mcpKillRT(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			got = string(b)
			if r.GetBody == nil {
				t.Errorf("%s: GetBody is nil", name)
			} else {
				rc, _ := r.GetBody()
				ab, _ := io.ReadAll(rc)
				again = string(ab)
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		})
		rt, err := McpPcaFetch(mcpKillAgent(t, "a"), mcpKillMapping(nil), "", next)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mcpKillPost(rt, body); err != nil {
			t.Fatal(err)
		}
		if got != body || again != body {
			t.Errorf("%s: body %q, GetBody %q", name, got, again)
		}
	}
}
