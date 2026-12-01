package pca

import (
	"errors"
	"strings"
	"testing"
)

func n5wStr(s string) *string { return &s }
func n5wBool(b bool) *bool    { return &b }

func n5wBodyPolicy() *GatewayFullPolicy { return &GatewayFullPolicy{ParamsBody: true} }

func TestN5wGwMissingPolicyFullyConfigured(t *testing.T) {
	o := &GatewayOptions{PolicyMode: "full", Audience: "a",
		ResolveGrant: func(any, map[string]any) map[string]any { return nil },
		Full: &GatewayFullPolicy{ParamsBody: true, Input: AuthorizeInput{
			StateStore: NewMemoryStateStore(),
			IsRevoked:  func(_, _ map[string]any) (bool, error) { return false, nil },
		}}}
	if got := gwMissingPolicy(o); len(got) != 0 {
		t.Fatalf("a complete full policy reports %v", got)
	}
	o.Full.Input.IsRevoked = nil
	if got := gwMissingPolicy(o); strings.Join(got, "|") != "isRevoked" {
		t.Fatalf("got %v", got)
	}
}

func TestN5wGwSignedParamsSources(t *testing.T) {
	_, msg := gwSignedParams(GatewayRequest{}, n5wBodyPolicy(), nil, true)
	if msg != "full policy mode reads the params from the body, and the request carries none" {
		t.Errorf("no body: %q", msg)
	}
	_, msg = gwSignedParams(GatewayRequest{Body: n5wStr("{nope")}, n5wBodyPolicy(), nil, true)
	if !strings.HasPrefix(msg, "the body is not strict JSON: ") {
		t.Errorf("bad body: %q", msg)
	}
	p, msg := gwSignedParams(GatewayRequest{Body: n5wStr(`{"a":"b"}`)}, n5wBodyPolicy(), nil, true)
	if msg != "" || p["a"] != "b" {
		t.Errorf("body params: %v %q", p, msg)
	}
	_, msg = gwSignedParams(GatewayRequest{Body: n5wStr(`[1]`)}, n5wBodyPolicy(), nil, true)
	if msg != "the request params are not a JSON object" {
		t.Errorf("array body: %q", msg)
	}
	fn := func(m map[string]any, err error) *GatewayFullPolicy {
		return &GatewayFullPolicy{ParamsFn: func(GatewayRequest) (map[string]any, error) { return m, err }}
	}
	_, msg = gwSignedParams(GatewayRequest{}, fn(nil, errors.New("boom")), nil, true)
	if msg != "the params function failed: boom" {
		t.Errorf("failing function: %q", msg)
	}
	_, msg = gwSignedParams(GatewayRequest{}, fn(nil, nil), nil, true)
	if msg != "the request params are not a JSON object" {
		t.Errorf("nil params: %q", msg)
	}
	p, msg = gwSignedParams(GatewayRequest{}, fn(map[string]any{"binding": 1.0}, nil), nil, true)
	if msg != "" || p["binding"] != 1.0 {
		t.Errorf("unbound mode keeps the params: %v %q", p, msg)
	}
}

func TestN5wGwSignedParamsBinding(t *testing.T) {
	f := &GatewayFullPolicy{ParamsFn: func(GatewayRequest) (map[string]any, error) { return map[string]any{"x": 1.0}, nil }}
	req := GatewayRequest{Method: "get", Path: "/p", Query: n5wStr("")}
	// a nil options value is the empty set
	out, msg := gwSignedParams(req, f, nil, false)
	if msg != "" || out["x"] != 1.0 {
		t.Fatalf("nil options: %v %q", out, msg)
	}
	b, _ := out["binding"].(map[string]any)
	if b["method"] != "GET" || b["path"] != "/p" {
		t.Errorf("binding: %v", out["binding"])
	}
	if _, has := b["authority"]; has {
		t.Errorf("authority bound without being asked: %v", b)
	}
	// the reserved member
	r := &GatewayFullPolicy{ParamsFn: func(GatewayRequest) (map[string]any, error) { return map[string]any{"binding": 1.0}, nil }}
	if _, msg := gwSignedParams(req, r, nil, false); msg != "the request params carry a 'binding' member (reserved for the request binding)" {
		t.Errorf("reserved member: %q", msg)
	}
	// attributes the proof must bind
	lacks := "request lacks an attribute the proof must bind (authority / body hash)"
	if _, msg := gwSignedParams(req, f, &GatewayBindOptions{Authority: true}, false); msg != lacks {
		t.Errorf("authority missing: %q", msg)
	}
	if _, msg := gwSignedParams(req, f, &GatewayBindOptions{Body: n5wBool(true)}, false); msg != lacks {
		t.Errorf("body hash missing: %q", msg)
	}
	withAuth := req
	withAuth.Authority = n5wStr("Example.COM")
	out, msg = gwSignedParams(withAuth, f, &GatewayBindOptions{Authority: true}, false)
	if msg != "" || out["binding"].(map[string]any)["authority"] != "example.com" {
		t.Errorf("authority present: %v %q", out, msg)
	}
	withBody := req
	withBody.BodySha256 = n5wStr("ABCD")
	out, msg = gwSignedParams(withBody, f, &GatewayBindOptions{Body: n5wBool(true)}, false)
	if msg != "" || out["binding"].(map[string]any)["body_sha256"] != "abcd" {
		t.Errorf("body hash present: %v %q", out, msg)
	}
	out, msg = gwSignedParams(req, f, &GatewayBindOptions{Body: n5wBool(false)}, false)
	if msg != "" {
		t.Errorf("an unrequested attribute is not demanded: %q", msg)
	}
	if _, has := out["binding"].(map[string]any)["body_sha256"]; has {
		t.Errorf("body hash bound without being asked: %v", out)
	}
	// a query that cannot be canonicalized
	bad := req
	bad.Query = n5wStr("%zz")
	if _, msg := gwSignedParams(bad, f, nil, false); !strings.HasPrefix(msg, "the request cannot be bound: ") {
		t.Errorf("bad query: %q", msg)
	}
}

func TestN5wGwHexAndDecode(t *testing.T) {
	for c, want := range map[byte]byte{'0': 0, '9': 9, 'a': 10, 'f': 15, 'A': 10, 'F': 15} {
		if got, ok := gwHex(c); !ok || got != want {
			t.Errorf("gwHex(%q) = %d %v", c, got, ok)
		}
	}
	for _, c := range []byte{'g', 'G', '/', ':', '@', '`'} {
		if _, ok := gwHex(c); ok {
			t.Errorf("gwHex(%q) accepted", c)
		}
	}
	if got, ok := gwDecodeURIComponent("%E0%A0%80"); !ok || got != "ࠀ" {
		t.Errorf("a three-byte sequence starting at E0: %q %v", got, ok)
	}
	_ = gwJSONString("x\xed\xa0") // a truncated surrogate sequence must not index past the end
}

func TestN5wGwAmbiguousPathUnreservedEscapes(t *testing.T) {
	for _, p := range []string{"/a%41b", "/a%5Ab", "/a%61b", "/a%7Ab", "/a%30b", "/a%39b", "/a%2Db", "/a%2Eb", "/a%5Fb", "/a%7Eb", "/a%41"} {
		if r, bad := GatewayAmbiguousPathReason(p); !bad || r != "non-canonical percent-encoding in path" {
			t.Errorf("%q: %q %v", p, r, bad)
		}
	}
	if r, bad := GatewayAmbiguousPathReason("/a%zz"); !bad || r != "malformed percent-encoding in path" {
		t.Errorf("malformed escape: %q %v", r, bad)
	}
	if r, bad := GatewayAmbiguousPathReason("%zz"); !bad || r != "malformed percent-encoding in path" {
		t.Errorf("malformed escape at the start: %q %v", r, bad)
	}
	if r, bad := GatewayAmbiguousPathReason("/a%20b"); bad {
		t.Errorf("an encoded space is canonical: %q", r)
	}
}

func TestN5wGwMemoryReplayGuardFull(t *testing.T) {
	g := GatewayMemoryReplayGuard(1, nil)
	now := 0.0
	if ok, err := g.Claim("a", 100, &now); !ok || err != nil {
		t.Fatalf("first claim: %v %v", ok, err)
	}
	ok, err := g.Claim("b", 100, &now)
	if ok || err == nil || err.Error() != "replay guard full" {
		t.Fatalf("a full guard: %v %v", ok, err)
	}
}

func TestN5wGwDecodeHeaderNotUTF8(t *testing.T) {
	s, err := gwDecodeHeader("_w")
	if s != "" || err == nil || err.Error() != "PCA-Action header does not decode to UTF-8 text" {
		t.Errorf("got %q, %v", s, err)
	}
}
