package pca

import (
	"strings"
	"testing"
)

func n5vGwReq(r GatewayWorkerRequest) GatewayRequest {
	return GatewayRequest{Method: "POST", Path: "/orders", Query: new(string), Headers: map[string]any{"PCA-Action": r.Headers["PCA-Action"]}}
}

// a configuration with exactly ONE missing component already denies every request (fail closed)
func TestN5vGatewayOneMissingComponentFailsClosed(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	if d := GatewayAuthorize(n5vGwReq(r), &o.Gateway); !d.Allow {
		t.Fatalf("the complete fixture must allow: %+v", d)
	}
	o, r = gwWorkerSignedFixture(t)
	o.Gateway.ReplayGuard = nil
	if got := gwMissingPolicy(&o.Gateway); len(got) != 1 {
		t.Fatalf("precondition: want exactly one missing component, got %v", got)
	}
	d := GatewayAuthorize(n5vGwReq(r), &o.Gateway)
	if d.Allow || d.Code != "proof-rejected" || d.Status != 403 ||
		!strings.Contains(d.Reason, "replayGuard") || !strings.HasSuffix(d.Reason, " (fail closed)") {
		t.Fatalf("decision: %+v", d)
	}
}

// without an injected clock the gateway reads the system clock instead of calling a nil function
func TestN5vGatewayDefaultsToSystemClock(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	o.Gateway.Now = nil
	d := GatewayAuthorize(n5vGwReq(r), &o.Gateway)
	if !d.Allow && d.Code == "" {
		t.Fatalf("a denial carries a code: %+v", d)
	}
	if d.Allow && d.Code != "" {
		t.Fatalf("an allow carries no code: %+v", d)
	}
}

// the authorizer is bound to a frozen COPY of the routes: editing the caller's slice afterwards changes nothing
func TestN5vGatewayCreateFreezesRoutes(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	gw, err := GatewayCreate(o.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	o.Gateway.Routes[0].Capability.Verb = "wire-money"
	d := gw(n5vGwReq(r))
	if !d.Allow {
		t.Fatalf("the frozen route still requires refund: %+v", d)
	}
}

// the authorizer is bound to a frozen COPY of the authorized plan roots
func TestN5vGatewayCreateFreezesPlanRoots(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	text, err := gwDecodeHeader(r.Headers["PCA-Action"])
	if err != nil {
		t.Fatal(err)
	}
	v, err := StrictParse(text)
	if err != nil {
		t.Fatal(err)
	}
	pc, _ := v.(map[string]any)
	plan, _ := pc["plan"].(map[string]any)
	root, _ := plan["root"].(string)
	if root == "" {
		t.Fatalf("precondition: the fixture proof carries a plan root: %v", pc["plan"])
	}
	o.Gateway.InsecureSkipPlanRootCheck = false
	o.Gateway.AuthorizedPlanRoots = []string{root}
	gw, err := GatewayCreate(o.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	o.Gateway.AuthorizedPlanRoots[0] = "not-the-root"
	d := gw(n5vGwReq(r))
	if !d.Allow {
		t.Fatalf("the frozen plan roots still authorize the proof: %+v", d)
	}
}

// an Envoy check without a body leaves the request body absent (not the text "null")
func TestN5vGwEnvoyRequestNoBody(t *testing.T) {
	r := gwEnvoyRequest(map[string]any{"headers": map[string]any{}})
	if r.Body != nil {
		t.Errorf("body without one: %q", *r.Body)
	}
	r = gwEnvoyRequest(map[string]any{"headers": map[string]any{}, "body": "{}"})
	if r.Body == nil || *r.Body != "{}" {
		t.Errorf("body: %v", r.Body)
	}
}

// the gRPC check's http.host is the request authority the proof may bind
func TestN5vGrpcHostIsTheAuthority(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	o.Gateway.BindRequest = &GatewayBindOptions{Authority: true}
	fn, err := GatewayEnvoyGrpcExtAuthz(o.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(http map[string]any) map[string]any {
		http["method"] = "POST"
		http["path"] = "/orders"
		http["headers"] = map[string]any{"pca-action": r.Headers["PCA-Action"]}
		return map[string]any{"attributes": map[string]any{"request": map[string]any{"http": http}}}
	}
	msg := func(out map[string]any) string {
		st, _ := out["status"].(map[string]any)
		s, _ := st["message"].(string)
		return s
	}
	if got := msg(fn(mk(map[string]any{}))); got != "request lacks an attribute the proof must bind (authority / body hash)" {
		t.Errorf("no host: %q", got)
	}
	if got := msg(fn(mk(map[string]any{"host": "api.test"}))); got != "the proof is not bound to this request (method/path/query/authority/body)" {
		t.Errorf("with host: %q", got)
	}
}

// a query parameter the URI encoder refuses is an error, never a silently dropped pair
func TestN5vGwLambdaQueryEncodeErrors(t *testing.T) {
	bad := "\xed\xa0\x80"
	if _, err := gwLambdaQuery(map[string]any{"queryStringParameters": map[string]any{bad: "v"}}); err == nil || err.Error() != "URI malformed" {
		t.Errorf("single key: %v", err)
	}
	if _, err := gwLambdaQuery(map[string]any{"queryStringParameters": map[string]any{"k": bad}}); err == nil || err.Error() != "URI malformed" {
		t.Errorf("single value: %v", err)
	}
	if _, err := gwLambdaQuery(map[string]any{"multiValueQueryStringParameters": map[string]any{"k": []any{bad}}}); err == nil || err.Error() != "URI malformed" {
		t.Errorf("multi value: %v", err)
	}
	if _, err := gwLambdaQuery(map[string]any{"multiValueQueryStringParameters": map[string]any{bad: []any{"v"}}}); err == nil || err.Error() != "URI malformed" {
		t.Errorf("multi key: %v", err)
	}
}

// both Lambda authorizers hand the request-building error to the caller
func TestN5vGwLambdaAuthorizersPropagateRequestErrors(t *testing.T) {
	o, _ := gwWorkerSignedFixture(t)
	event := map[string]any{"queryStringParameters": map[string]any{"k": "\xed\xa0\x80"}}
	simple, err := GatewayLambdaSimpleAuthorizer(o.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := simple(event); err == nil || out != nil {
		t.Errorf("simple: %v %v", out, err)
	}
	iam, err := GatewayLambdaAuthorizer(o.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := iam(event); err == nil || out != nil {
		t.Errorf("iam: %v %v", out, err)
	}
}
