package pca

import "testing"

func gwWorkerKillOpts() GatewayWorkerOptions {
	return GatewayWorkerOptions{
		Gateway: GatewayOptions{
			PolicyMode:     "signature-only",
			UnmatchedRoute: "allow",
			RequireChecks:  []string{},
			ReplayGuard:    GatewayMemoryReplayGuard(10, func() float64 { return 0 }),
		},
		Next:    func(r GatewayWorkerRequest) (any, error) { return r, nil },
		Respond: func(body string, status int, headers map[string]string) any { return body },
	}
}

// gwUrlParts: an empty authority ("http:///p") keeps its path, and a target that starts with "?" has the root path.
func TestGatewayWorkerUrlPartsEdges(t *testing.T) {
	path, authority, query := gwUrlParts("http:///p")
	if path != "/p" || authority != "" || query != "" {
		t.Fatalf("got %q %q %q", path, authority, query)
	}
	path, authority, query = gwUrlParts("?a=1")
	if path != "/" || authority != "" || query != "a=1" {
		t.Fatalf("got %q %q %q", path, authority, query)
	}
}

// GatewayCloudflareWorker needs BOTH Next and Respond, each on its own.
func TestGatewayWorkerRequiresNextAndRespond(t *testing.T) {
	o := gwWorkerKillOpts()
	o.Next = nil
	if _, err := GatewayCloudflareWorker(o); err == nil {
		t.Fatal("a missing Next must be refused")
	}
	o = gwWorkerKillOpts()
	o.Respond = nil
	if _, err := GatewayCloudflareWorker(o); err == nil {
		t.Fatal("a missing Respond must be refused")
	}
	if _, err := GatewayCloudflareWorker(gwWorkerKillOpts()); err != nil {
		t.Fatal(err)
	}
}

// The request handed upstream carries the lower-cased header names.
func TestGatewayWorkerForwardsLowerCasedHeaders(t *testing.T) {
	w, err := GatewayCloudflareWorker(gwWorkerKillOpts())
	if err != nil {
		t.Fatal(err)
	}
	out, err := w(GatewayWorkerRequest{Method: "GET", URL: "http://h/x", Headers: map[string]string{"X-Foo": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	r, ok := out.(GatewayWorkerRequest)
	if !ok {
		t.Fatalf("not forwarded: %v", out)
	}
	if r.Headers["x-foo"] != "1" || len(r.Headers) != 1 {
		t.Fatalf("headers %v", r.Headers)
	}
}
