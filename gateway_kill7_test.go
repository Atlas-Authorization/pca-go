package pca

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestP8xGwJSONStringEscapesAndRawBytes(t *testing.T) {
	cases := map[string]string{
		"\b\f\n\r\t":    "\"\\b\\f\\n\\r\\t\"",
		"\x01\x1f":      "\"\\u0001\\u001f\"",
		"\"\\":          "\"\\\"\\\\\"",
		"\xed\xc0\x80":  "\"\xed\xc0\x80\"",
		"a\xa0\xa0":     "\"a\xa0\xa0\"",
		"\xed\xa0\x80":  "\"\\ud800\"",
		"\xed\xbf\xbf!": "\"\\udfff!\"",
	}
	for in, want := range cases {
		if got := gwJSONString(in); got != want {
			t.Errorf("gwJSONString(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestP8xGwHexAndPercentByteFailuresReturnZero(t *testing.T) {
	if b, ok := gwHex('g'); ok || b != 0 {
		t.Errorf("gwHex(g) = %d %v", b, ok)
	}
	for _, s := range []string{"%zz", "%4", "%4g", "%g4", "41%", "x41"} {
		i := 0
		if s == "41%" {
			i = 2
		}
		if b, ok := gwPercentByte(s, i); ok || b != 0 {
			t.Errorf("gwPercentByte(%q,%d) = %d %v", s, i, b, ok)
		}
	}
	if b, ok := gwPercentByte("%41", 0); !ok || b != 'A' {
		t.Errorf("gwPercentByte(%%41) = %d %v", b, ok)
	}
	if got, ok := gwDecodeURIComponent("%C3%BF"); !ok || got != "\u00ff" {
		t.Errorf("a continuation byte of 0xBF is valid: %q %v", got, ok)
	}
}

func TestP8xGwExtractPCActnSuccessHasNoCode(t *testing.T) {
	m, code, why := gwExtractPCActn(map[string]any{"pca-action": B64u([]byte(`{"a":1}`))})
	if m == nil || code != "" || why != "" {
		t.Fatalf("got %v %q %q", m, code, why)
	}
}

func TestP8xGwPresentedArtifactsUndecodableNarrowIsAbsent(t *testing.T) {
	req := GatewayRequest{Headers: map[string]any{"pca-narrow": B64u([]byte("not json"))}}
	out := GatewayPresentedArtifacts(req, nil)
	if _, has := out["narrow"]; has {
		t.Fatalf("an unparseable narrow header is dropped: %v", out)
	}
	req = GatewayRequest{Headers: map[string]any{"pca-narrow": B64u([]byte(`{"x":1}`)), "pca-discharges": B64u([]byte(`[1]`))}}
	out = GatewayPresentedArtifacts(req, nil)
	if _, has := out["narrow"]; !has {
		t.Fatalf("narrow missing: %v", out)
	}
	if d, _ := out["discharges"].([]any); len(d) != 1 {
		t.Fatalf("discharges: %v", out)
	}
}

func TestP8xGwMatchPathWildcards(t *testing.T) {
	for _, c := range []struct {
		pat, path string
		want      bool
	}{{"/*", "x", true}, {"/*", "", true}, {"*", "x", true}, {"*", "", true}, {"/a/*", "/a", true}, {"/a/*", "/ab", false}, {"/a*", "/ab", true}, {"/a", "/ab", false}} {
		if got := gwMatchPath(c.pat, c.path); got != c.want {
			t.Errorf("gwMatchPath(%q,%q) = %v", c.pat, c.path, got)
		}
	}
}

func TestP8xGwMissingPolicyFullEachComponent(t *testing.T) {
	mk := func() *GatewayOptions {
		return &GatewayOptions{PolicyMode: "full", Audience: "a",
			ResolveGrant: func(any, map[string]any) map[string]any { return nil },
			Full: &GatewayFullPolicy{ParamsBody: true, Input: AuthorizeInput{
				StateStore: NewMemoryStateStore(),
				IsRevoked:  func(_, _ map[string]any) (bool, error) { return false, nil },
			}}}
	}
	const pm = "params ('body' or a function)"
	check := func(name string, o *GatewayOptions, want string) {
		t.Helper()
		if got := strings.Join(gwMissingPolicy(o), "|"); got != want {
			t.Errorf("%s: got %q want %q", name, got, want)
		}
	}
	check("complete", mk(), "")
	o := mk()
	o.Audience = ""
	check("audience", o, "audience")
	o = mk()
	o.ResolveGrant = nil
	check("resolveGrant", o, "resolveGrant")
	o = mk()
	o.Full.Input.StateStore = nil
	check("state", o, "state")
	o = mk()
	o.Full.Input.IsRevoked = nil
	check("isRevoked", o, "isRevoked")
	o = mk()
	o.Full.ParamsBody = false
	check("no params", o, pm)
	o.Full.ParamsFn = func(GatewayRequest) (map[string]any, error) { return nil, nil }
	check("fn only", o, "")
	o = mk()
	o.Full = nil
	check("no full", o, "state|isRevoked|"+pm)
}

func TestP8xGwQueryOfTargetFragmentAtStart(t *testing.T) {
	for in, want := range map[string]string{"?#f": "", "/p?a=1#f": "a=1", "/p?a=1": "a=1", "/p#f": "", "/p?": ""} {
		if got := gwQueryOfTarget(in); got != want {
			t.Errorf("gwQueryOfTarget(%q) = %q want %q", in, got, want)
		}
	}
}

func TestP8xGwEnvoyRequestBodyOnlyWhenPresent(t *testing.T) {
	r := gwEnvoyRequest(map[string]any{"method": "GET", "path": "/p"})
	if r.Body != nil {
		t.Fatalf("no body expected: %v", *r.Body)
	}
	r = gwEnvoyRequest(map[string]any{"method": "GET", "path": "/p", "body": "xyz"})
	if r.Body == nil || *r.Body != "xyz" {
		t.Fatalf("body not carried: %v", r.Body)
	}
}

func TestP8xGwEncodeURIComponentEveryAscii(t *testing.T) {
	const hexd = "0123456789ABCDEF"
	for c := 0; c < 128; c++ {
		b := byte(c)
		keep := b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.IndexByte("-_.!~*'()", b) >= 0
		want := string([]byte{b})
		if !keep {
			want = "%" + string([]byte{hexd[b>>4], hexd[b&15]})
		}
		if got, err := gwEncodeURIComponent(string([]byte{b})); err != nil || got != want {
			t.Errorf("encode %#x = %q %v, want %q", c, got, err, want)
		}
	}
}

func TestP8xGwLambdaMethodPathMixedSources(t *testing.T) {
	const arn = "arn:aws:execute-api:us-east-1:123:abc/prod/POST/a/b"
	if m, p := gwLambdaMethodPath(map[string]any{"rawPath": "/p", "methodArn": arn}); m != "POST" || p != "/p" {
		t.Errorf("path only: %q %q", m, p)
	}
	if m, p := gwLambdaMethodPath(map[string]any{"httpMethod": "GET", "methodArn": arn}); m != "GET" || p != "/a/b" {
		t.Errorf("method only: %q %q", m, p)
	}
	if m, p := gwLambdaMethodPath(map[string]any{"httpMethod": "GET", "path": "/q", "methodArn": arn}); m != "GET" || p != "/q" {
		t.Errorf("both: %q %q", m, p)
	}
}

func TestP8xGwLambdaQueryErrorReturnsEmpty(t *testing.T) {
	bad := "\xed\xa0\x80"
	for name, ev := range map[string]map[string]any{
		"multi value":  {"multiValueQueryStringParameters": map[string]any{"k": []any{bad}}},
		"multi key":    {"multiValueQueryStringParameters": map[string]any{bad: []any{"v"}}},
		"single value": {"queryStringParameters": map[string]any{"k": bad}},
	} {
		if q, err := gwLambdaQuery(ev); err == nil || q != "" {
			t.Errorf("%s: %q %v", name, q, err)
		}
	}
}

// ---- end-to-end decisions over a really signed PCActn -------------------------------------------------------------------

func p8xReq(h map[string]string) GatewayRequest {
	return GatewayRequest{Method: "POST", Path: "/orders", Query: new(string), Headers: map[string]any{"PCA-Action": h["PCA-Action"]}}
}

// p8xFullGateway is a full-policy gateway plus a request whose PCActn is signed over the bound empty params.
func p8xFullGateway(t *testing.T) (*GatewayOptions, GatewayRequest) {
	t.Helper()
	o, _ := gwWorkerSignedFixture(t)
	g := killFixGrant(t)
	q := new(string)
	bind := false
	binding, err := GatewayRequestBinding(GatewayRequest{Method: "POST", Path: "/orders", Query: q}, &GatewayBindOptions{Body: &bind})
	if err != nil {
		t.Fatal(err)
	}
	params, err := GatewayBindParams(map[string]any{}, binding)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(killFixPCActn(t, g, killAction{Params: params}))
	if err != nil {
		t.Fatal(err)
	}
	o.Gateway.PolicyMode = "full"
	o.Gateway.ReplayGuard = nil
	o.Gateway.Full = &GatewayFullPolicy{
		ParamsFn: func(GatewayRequest) (map[string]any, error) { return map[string]any{}, nil },
		Input: AuthorizeInput{
			StateStore: NewMemoryStateStore(),
			IsRevoked:  func(_, _ map[string]any) (bool, error) { return false, nil },
		},
	}
	req := GatewayRequest{Method: "POST", Path: "/orders", Query: q, Headers: map[string]any{"PCA-Action": B64u(raw)}}
	return &o.Gateway, req
}

func TestP8xGatewayFullPolicyAllowsThenReplays(t *testing.T) {
	o, req := p8xFullGateway(t)
	d := GatewayAuthorize(req, o)
	if !d.Allow || d.Reason != "proof-carrying action authorized (full policy)" || d.PolicyVerdict["allow"] != true || d.PolicyVerdict["checks"] == nil {
		t.Fatalf("first: %+v", d)
	}
	d = GatewayAuthorize(req, o)
	if d.Allow || d.Code != "replayed-proof" || d.PolicyVerdict["allow"] != false {
		t.Fatalf("replay: %+v", d)
	}
}

func TestP8xGatewayFullPolicyRequireProofWithoutRoute(t *testing.T) {
	o, req := p8xFullGateway(t)
	o.Routes = nil
	o.UnmatchedRoute = "require-proof"
	if d := GatewayAuthorize(req, o); !d.Allow {
		t.Fatalf("%+v", d)
	}
}

func TestP8xGatewayFullPolicyRevokedIsPlainRejection(t *testing.T) {
	o, req := p8xFullGateway(t)
	o.Full.Input.IsRevoked = func(_, _ map[string]any) (bool, error) { return true, nil }
	d := GatewayAuthorize(req, o)
	if d.Allow || d.Code != "proof-rejected" || d.Reason == "" || d.PolicyVerdict["allow"] != false || d.PolicyVerdict["reason"] != d.Reason {
		t.Fatalf("%+v", d)
	}
}

func TestP8xGatewayFullParamsFailureAndMismatch(t *testing.T) {
	o, req := p8xFullGateway(t)
	o.Full.ParamsFn = func(GatewayRequest) (map[string]any, error) { return nil, errTest("boom") }
	d := GatewayAuthorize(req, o)
	if d.Allow || d.Status != 403 || d.Code != "request-mismatch" || d.Reason != "the params function failed: boom" {
		t.Fatalf("params fn: %+v", d)
	}
	o, req = p8xFullGateway(t)
	o.Full.ParamsFn = func(GatewayRequest) (map[string]any, error) { return map[string]any{"x": "y"}, nil }
	d = GatewayAuthorize(req, o)
	if d.Allow || d.Status != 403 || d.Code != "request-mismatch" || d.Reason != "the proof is not bound to this request (params/method/path/query/authority)" {
		t.Fatalf("mismatch: %+v", d)
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }

func TestP8xGatewaySignatureOnlyRequiredChecks(t *testing.T) {
	for check, want := range map[string]string{"nonexistent": "required check 'nonexistent' is absent", "attestation": "required check 'attestation' is not-enforced"} {
		o, r := gwWorkerSignedFixture(t)
		o.Gateway.RequireChecks = []string{check}
		d := GatewayAuthorize(p8xReq(r.Headers), &o.Gateway)
		if d.Allow || d.Status != 403 || d.Code != "proof-rejected" || d.Reason != want {
			t.Errorf("%s: %+v", check, d)
		}
	}
}

func TestP8xGatewayUnbindablePathIs403(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	path := "/orders\xed\xa0\x80"
	o.Gateway.Routes = []GatewayRoute{{Path: path, Capability: GatewayCapability{Verb: "refund"}}}
	req := p8xReq(r.Headers)
	req.Path = path
	d := GatewayAuthorize(req, &o.Gateway)
	if d.Allow || d.Status != 403 || d.Code != "request-mismatch" {
		t.Fatalf("%+v", d)
	}
}

func TestP8xGatewayProxyForwardsOrDenies(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	calls := 0
	var seen GatewayRequest
	px, err := GatewayProxy(o.Gateway, func(req GatewayRequest, d GatewayDecision) (any, error) {
		calls++
		seen = req
		return "up", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	req := p8xReq(r.Headers)
	req.Headers["X-PCA-Verb"] = "forged"
	out, err := px(req)
	if err != nil || out != "up" || calls != 1 {
		t.Fatalf("allow: %v %v %d", out, err, calls)
	}
	if v, _ := seen.Headers["X-PCA-Verb"].(string); v == "forged" {
		t.Fatalf("a client-supplied x-pca header reached the upstream: %v", seen.Headers)
	}
	out, err = px(GatewayRequest{Method: "POST", Path: "/orders", Query: new(string), Headers: map[string]any{}})
	m, _ := out.(map[string]any)
	if err != nil || calls != 1 || m == nil || m["status"] != 401 {
		t.Fatalf("deny: %v %v %d", out, err, calls)
	}
	if _, err := GatewayProxy(GatewayOptions{}, nil); err == nil {
		t.Fatal("an incomplete configuration is refused")
	}
}

func TestP8xGwVerdictJSONReasonOnlyWhenSet(t *testing.T) {
	v := &GatewayVerdict{Allow: true, Checks: map[string]string{"wire": "pass"}}
	if got := v.json(); got != `{"allow":true,"checks":{"wire":"pass"}}` {
		t.Errorf("no reason: %s", got)
	}
	v = &GatewayVerdict{Allow: false, Checks: map[string]string{}, Reason: "why"}
	if got := v.json(); got != `{"allow":false,"checks":{},"reason":"why"}` {
		t.Errorf("reason: %s", got)
	}
}

func TestP8xGwToStringNonNumberFallsBackToSprint(t *testing.T) {
	if got := gwToString(struct{ X int }{5}); got != "{5}" {
		t.Errorf("struct: %q", got)
	}
	if got := gwToString(1.5); got != "1.5" {
		t.Errorf("number: %q", got)
	}
}
