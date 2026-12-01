package pca

import (
	"strings"
	"testing"
)

// An injected name that does not start with x-pca- (the list is exported and extendable) is still refused when a client sends it.
func TestM4xGatewayWorkerRefusesExplicitInjectedHeaderOutsidePrefix(t *testing.T) {
	saved := GatewayInjectedHeaders
	GatewayInjectedHeaders = append(append([]string{}, saved...), "x-m4x-secret")
	defer func() { GatewayInjectedHeaders = saved }()
	o := gwWorkerKillOpts()
	o.NoRewrite = true
	w, err := GatewayCloudflareWorker(o)
	if err != nil {
		t.Fatal(err)
	}
	out, err := w(GatewayWorkerRequest{Method: "GET", URL: "http://h/x", Headers: map[string]string{"X-M4x-Secret": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := out.(string); !ok || !strings.Contains(s, "forged-pca-header") {
		t.Fatalf("a client copy of an injected header is refused: %v", out)
	}
}
