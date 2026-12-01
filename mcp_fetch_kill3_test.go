package pca

import (
	"net/http"
	"testing"
)

func TestM5xMcpPcaFetchDefaultsToDefaultTransport(t *testing.T) {
	rt, err := McpPcaFetch(mcpKillAgent(t, "a"), mcpKillMapping(nil), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := rt.(*mcpFetchTransport)
	if !ok || tr.next != http.DefaultTransport {
		t.Fatalf("a nil next must default to http.DefaultTransport: %#v", rt)
	}
}
