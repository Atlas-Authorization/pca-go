package pca

import (
	"encoding/json"
	"strings"
	"testing"
)

// gwWorkerSignedFixture is a worker request carrying a fully verified PCActn bound to POST /orders, plus the gateway options that
// accept it (signature-only, revocation hook ok, memory replay guard, fixed clock).
func gwWorkerSignedFixture(t *testing.T) (GatewayWorkerOptions, GatewayWorkerRequest) {
	t.Helper()
	g := killFixGrant(t)
	const url = "http://api.test/orders"
	binding, err := GatewayRequestBinding(GatewayRequest{Method: "POST", Path: "/orders", Query: new(string)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := killFixPCActn(t, g, killAction{Params: binding})
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	now := killFixNow
	o := GatewayWorkerOptions{
		Gateway: GatewayOptions{
			PolicyMode:                "signature-only",
			Audience:                  killFixAud,
			Routes:                    []GatewayRoute{{Path: "/orders", Capability: GatewayCapability{Verb: "refund"}}},
			ResolveGrant:              func(any, map[string]any) map[string]any { return g.Grant },
			InsecureSkipPlanRootCheck: true,
			ReplayGuard:               GatewayMemoryReplayGuard(10, func() float64 { return float64(now) }),
			Now:                       func() int64 { return now },
			Revocation: func(_, _ map[string]any, _ int64) (GatewayHookResult, error) {
				return GatewayHookResult{Enforced: true, OK: true}, nil
			},
		},
		Next:    func(r GatewayWorkerRequest) (any, error) { return "forwarded", nil },
		Respond: func(body string, status int, headers map[string]string) any { return body },
	}
	r := GatewayWorkerRequest{Method: "POST", URL: url, Headers: map[string]string{"PCA-Action": B64u(raw)}}
	return o, r
}

// Signature-only mode never hands the request body to the gateway, even when a (stray) full policy asks for body params, and only
// the headers the request carries reach it.
func TestGatewayWorkerSignatureOnlyNoBodyAndOnlyPresentHeaders(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	o.Gateway.Full = &GatewayFullPolicy{ParamsBody: true}
	var seen *GatewayRequest
	o.Gateway.CheckProof = func(ctx GatewayProofContext) (bool, string, error) {
		c := ctx.Request
		seen = &c
		return true, "", nil
	}
	w, err := GatewayCloudflareWorker(o)
	if err != nil {
		t.Fatal(err)
	}
	r.Body = `{"a":1}`
	out, err := w(r)
	if err != nil || out != "forwarded" {
		t.Fatalf("not allowed: %v %v", out, err)
	}
	if seen == nil {
		t.Fatal("checkProof not reached")
	}
	if seen.Body != nil {
		t.Fatalf("body leaked into a signature-only decision: %q", *seen.Body)
	}
	if len(seen.Headers) != 1 || seen.Headers["pca-action"] == nil {
		t.Fatalf("headers %v", seen.Headers)
	}
}

// Full mode with body params reads the request body: a verified proof that does not bind it is refused as unbound, not as
// "the request carries no body".
func TestGatewayWorkerFullBodyModeReadsBody(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	o.Gateway.PolicyMode = "full"
	o.Gateway.ReplayGuard = nil
	o.Gateway.Full = &GatewayFullPolicy{ParamsBody: true, Input: AuthorizeInput{
		StateStore: NewMemoryStateStore(),
		IsRevoked:  func(_, _ map[string]any) (bool, error) { return false, nil },
	}}
	w, err := GatewayCloudflareWorker(o)
	if err != nil {
		t.Fatal(err)
	}
	r.Body = `{"a":1}`
	out, err := w(r)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := out.(string)
	if !strings.Contains(s, "request-mismatch") || !strings.Contains(s, "not bound to this request") {
		t.Fatalf("got %v", out)
	}
}
