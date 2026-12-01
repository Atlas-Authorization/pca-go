package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestL7zGwToStringListKeepsNullSlots(t *testing.T) {
	if got := gwToString([]any{"a", nil, "b"}); got != "a,,b" {
		t.Fatalf("got %q", got)
	}
	if got := gwToString(nil); got != "null" {
		t.Fatalf("got %q", got)
	}
}

func TestL7zGwHeadersNeverNil(t *testing.T) {
	if m := gwHeaders("not a map"); m == nil || len(m) != 0 {
		t.Fatalf("got %#v", m)
	}
	in := map[string]any{"a": "b"}
	if m := gwHeaders(in); len(m) != 1 || m["a"] != "b" {
		t.Fatalf("got %#v", m)
	}
}

func TestL7zGwJSONStringLoneSurrogates(t *testing.T) {
	cases := map[string]string{
		"\xed\xa0\x80z":     `"\ud800z"`,
		"\xed\xbf\xbf":      `"\udfff"`,
		"\xed\xa2\x9f":      `"\ud89f"`,
		"\xed\xa0\x80\xed\xb0\x80": `"𐀀"`,
		"\xed\x9f\xbf":      "\"\xed\x9f\xbf\"",
		"\xed\xa0":          "\"\xed\xa0\"",
		"\xedz\x80":         "\"\xedz\x80\"",
	}
	for in, want := range cases {
		if got := gwJSONString(in); got != want {
			t.Errorf("gwJSONString(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestL7zGwDecodeURIComponent(t *testing.T) {
	good := map[string]string{
		"%C3%A9":       "é",
		"%E2%82%AC":    "€",
		"%EF%BB%BF":    "\uFEFF",
		"%F0%9F%98%80": "😀",
		"a%2Fb":        "a/b",
	}
	for in, want := range good {
		got, ok := gwDecodeURIComponent(in)
		if !ok || got != want {
			t.Errorf("decode %q = %q %v, want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"%", "%4", "%zz", "%C3", "%C3%28", "%80", "%E2%82", "%C0%80"} {
		if got, ok := gwDecodeURIComponent(bad); ok || got != "" {
			t.Errorf("decode %q = %q %v, want failure", bad, got, ok)
		}
	}
}

func TestL7zGwU16Less(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"a", "ab", true},
		{"ab", "a", false},
		{"a", "a", false},
		{"", "", false},
		{"", "a", true},
		{"b", "ab", false},
		{"\U0001F600", "￿", true}, // UTF-16 order: the surrogate pair D83D sorts before FFFF
	}
	for _, c := range cases {
		if got := gwU16Less(c.a, c.b); got != c.want {
			t.Errorf("gwU16Less(%q,%q) = %v", c.a, c.b, got)
		}
	}
}

func TestL7zGatewayCanonicalQueryErrors(t *testing.T) {
	q := "=a&=b"
	if out, err := GatewayCanonicalQuery(&q); err == nil || out != "" || err.Error() != "duplicate query parameter ''" {
		t.Errorf("empty names: %q %v", out, err)
	}
	q = "%zz=1"
	if out, err := GatewayCanonicalQuery(&q); err == nil || out != "" || err.Error() != "query parameter name has a malformed percent escape" {
		t.Errorf("bad escape: %q %v", out, err)
	}
	q = "b=2&a=1"
	if out, err := GatewayCanonicalQuery(&q); err != nil || out != "a=1&b=2" {
		t.Errorf("sorted: %q %v", out, err)
	}
}

func TestL7zGatewayBindParamsEmptyParams(t *testing.T) {
	out, err := GatewayBindParams(map[string]any{}, map[string]any{"v": "1"})
	if err != nil || len(out) != 1 || out["binding"] == nil {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestL7zGatewayHeaderLists(t *testing.T) {
	if v := GatewayHeader(map[string]any{"X-A": []string{"one", "two"}}, "x-a"); v != "one" {
		t.Errorf("[]string: %v", v)
	}
	if v := GatewayHeader(map[string]any{"X-A": []string{"only"}}, "x-a"); v != "only" {
		t.Errorf("single []string: %v", v)
	}
	if v := GatewayHeader(map[string]any{"X-A": []string{}}, "x-a"); v != nil {
		t.Errorf("empty []string: %v", v)
	}
	if v := GatewayHeader(map[string]any{"X-A": []any{"one", "two"}}, "x-a"); v != "one" {
		t.Errorf("[]any: %v", v)
	}
	if v := GatewayHeader(map[string]any{"X-A": []any{"only"}}, "x-a"); v != "only" {
		t.Errorf("single []any: %v", v)
	}
	if v := GatewayHeader(map[string]any{"X-A": []any{}}, "x-a"); v != nil {
		t.Errorf("empty []any: %v", v)
	}
}

func TestL7zGwDecodeHeader(t *testing.T) {
	s, err := gwDecodeHeader(5)
	if s != "" || err == nil || err.Error() != "PCA-Action header is not strict unpadded base64url" {
		t.Errorf("non-string: %q %v", s, err)
	}
	s, err = gwDecodeHeader("!!!")
	if s != "" || err == nil || err.Error() != "PCA-Action header is not strict unpadded base64url" {
		t.Errorf("bad base64: %q %v", s, err)
	}
	s, err = gwDecodeHeader(B64u([]byte("hi")))
	if s != "hi" || err != nil {
		t.Errorf("good: %q %v", s, err)
	}
	s, err = gwDecodeHeader(B64u([]byte{0xff, 0xfe}))
	if s != "" || err == nil || err.Error() != "PCA-Action header does not decode to UTF-8 text" {
		t.Errorf("not utf-8: %q %v", s, err)
	}
}

func TestL7zGwDecodePCActnLimits(t *testing.T) {
	exact := "{}" + strings.Repeat(" ", MaxArtifactBytes-2)
	if m, err := gwDecodePCActn(exact); err != nil || m == nil {
		t.Errorf("a document of exactly the cap: %v %v", m, err)
	}
	if _, err := gwDecodePCActn(exact + " "); err == nil || err.Error() != ArtifactSizeReason {
		t.Errorf("over the cap: %v", err)
	}
	_, perr := StrictParse("{x")
	if _, err := gwDecodePCActn("{x"); err == nil || perr == nil || err.Error() != perr.Error() {
		t.Errorf("malformed: %v vs %v", err, perr)
	}
	if _, err := gwDecodePCActn("[]"); err == nil || err.Error() != "decodePCActn: not an object" {
		t.Errorf("array: %v", err)
	}
}

func TestL7zGwExtractPCActn(t *testing.T) {
	m, code, why := gwExtractPCActn(map[string]any{"pca-action": B64u([]byte(`{"a":1}`))})
	if m == nil || code != "" || why != "" {
		t.Errorf("good: %v %q %q", m, code, why)
	}
	m, code, why = gwExtractPCActn(map[string]any{"pca-action": "!!!"})
	if m != nil || code != "invalid-proof" || !strings.HasPrefix(why, "undecodable "+GatewayPCAHeader+" header: ") {
		t.Errorf("bad: %v %q %q", m, code, why)
	}
	if m, code, _ = gwExtractPCActn(map[string]any{}); m != nil || code != "no-proof" {
		t.Errorf("absent: %v %q", m, code)
	}
	if m, code, _ = gwExtractPCActn(map[string]any{"pca-action": ""}); m != nil || code != "no-proof" {
		t.Errorf("empty: %v %q", m, code)
	}
}

func TestL7zGwMissingPolicyFull(t *testing.T) {
	got := gwMissingPolicy(&GatewayOptions{PolicyMode: "full"})
	want := []string{"audience", "resolveGrant", "state", "isRevoked", "params ('body' or a function)"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v", got)
	}
}

func TestL7zProvenanceLogReAddKeepsOrder(t *testing.T) {
	l := GatewayMemoryProvenanceLog(2)
	l.Add("a", map[string]any{"origin": "o1"})
	l.Add("b", map[string]any{"origin": "o1"})
	l.Add("b", map[string]any{"origin": "o2"})
	l.Add("c", map[string]any{"origin": "o1"})
	if n := len(l.Seen("a")); n != 0 {
		t.Errorf("a should be the oldest and dropped: %d", n)
	}
	if n := len(l.Seen("b")); n != 2 {
		t.Errorf("b: %d", n)
	}
	if n := len(l.Seen("c")); n != 1 {
		t.Errorf("c: %d", n)
	}
}

func TestL7zGwRunHooksRecoverPanics(t *testing.T) {
	o := &GatewayOptions{Revocation: func(_, _ map[string]any, _ int64) (GatewayHookResult, error) { panic("revoke-boom") }}
	if _, err := gwRunRevocation(o, nil, nil, 0); err == nil || err.Error() != "revoke-boom" {
		t.Errorf("revocation: %v", err)
	}
	o = &GatewayOptions{CheckProof: func(GatewayProofContext) (bool, string, error) { panic("proof-boom") }}
	if _, _, err := gwCheckProof(o, GatewayProofContext{}); err == nil || err.Error() != "proof-boom" {
		t.Errorf("checkProof: %v", err)
	}
}

func l7zGwVerifyBase(t *testing.T) (map[string]any, map[string]any) {
	t.Helper()
	g := killFixGrant(t)
	return l7zNorm(t, killFixPCActn(t, g, killAction{})), l7zNorm(t, g.Grant)
}

func TestL7zGwVerifyRevocationHook(t *testing.T) {
	p, grant := l7zGwVerifyBase(t)
	reasonStr := "nope"
	mk := func(aud string, h func(_, _ map[string]any, _ int64) (GatewayHookResult, error)) *GatewayVerdict {
		o := &GatewayOptions{Audience: aud, InsecureSkipPlanRootCheck: true, Revocation: h}
		v, _, _ := gwVerify(p, grant, o, killFixNow)
		return v
	}
	ok := func(_, _ map[string]any, _ int64) (GatewayHookResult, error) {
		return GatewayHookResult{Enforced: true, OK: true}, nil
	}
	if v := mk(killFixAud, ok); !v.Allow || v.Checks["revocation"] != "pass" {
		t.Fatalf("base verdict: %+v", v)
	}
	boom := func(_, _ map[string]any, _ int64) (GatewayHookResult, error) { panic(errors.New("boom")) }
	if v := mk(killFixAud, boom); v.Allow || v.Reason != "malformed PCActn: boom" || v.Checks["revocation"] != "fail" {
		t.Errorf("panicking hook: %+v", v)
	}
	rej := func(_, _ map[string]any, _ int64) (GatewayHookResult, error) {
		return GatewayHookResult{Enforced: true, OK: false, Reason: &reasonStr}, nil
	}
	if v := mk(killFixAud, rej); v.Allow || v.Reason != "revocation: nope" {
		t.Errorf("rejecting hook: %+v", v)
	}
	rejNoWhy := func(_, _ map[string]any, _ int64) (GatewayHookResult, error) {
		return GatewayHookResult{Enforced: true, OK: false}, nil
	}
	if v := mk(killFixAud, rejNoWhy); v.Allow || v.Reason != "revocation: rejected" {
		t.Errorf("rejecting hook without reason: %+v", v)
	}
	off := func(_, _ map[string]any, _ int64) (GatewayHookResult, error) { return GatewayHookResult{}, nil }
	if v := mk(killFixAud, off); !v.Allow || v.Checks["revocation"] != "not-enforced" {
		t.Errorf("unenforced hook: %+v", v)
	}

	// a proof the core already refused keeps the core's reason
	base := mk("some-other-audience", nil)
	if base.Allow || base.Reason == "" {
		t.Fatalf("core should refuse the audience: %+v", base)
	}
	if v := mk("some-other-audience", boom); v.Allow || v.Reason != base.Reason {
		t.Errorf("panicking hook over a core failure: %q want %q", v.Reason, base.Reason)
	}
	if v := mk("some-other-audience", rej); v.Allow || v.Reason != base.Reason {
		t.Errorf("rejecting hook over a core failure: %q want %q", v.Reason, base.Reason)
	}
}

func TestL7zGatewayAuthorizeWithoutResolver(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	o.Gateway.ResolveGrant = nil
	req := GatewayRequest{Method: "POST", Path: "/orders", Headers: map[string]any{"PCA-Action": r.Headers["PCA-Action"]}}
	d := GatewayAuthorize(req, &o.Gateway)
	if d.Allow || d.Code != "unknown-grant" || d.Status != 401 {
		t.Fatalf("decision: %+v", d)
	}
}

func TestL7zGwQueryOfTarget(t *testing.T) {
	cases := map[string]string{"/p": "", "/p?a=1": "a=1", "/p?a=1#f": "a=1", "/p?#frag": "", "/p?": ""}
	for in, want := range cases {
		if got := gwQueryOfTarget(in); got != want {
			t.Errorf("gwQueryOfTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestL7zGwEnvoyRequestAuthority(t *testing.T) {
	r := gwEnvoyRequest(map[string]any{"headers": map[string]any{}})
	if r.Authority != nil {
		t.Errorf("authority without one: %q", *r.Authority)
	}
	r = gwEnvoyRequest(map[string]any{"headers": map[string]any{}, "authority": "api.test"})
	if r.Authority == nil || *r.Authority != "api.test" {
		t.Errorf("authority: %v", r.Authority)
	}
	r = gwEnvoyRequest(map[string]any{"headers": map[string]any{":authority": "h2.test"}})
	if r.Authority == nil || *r.Authority != "h2.test" {
		t.Errorf("pseudo-header authority: %v", r.Authority)
	}
}

func TestL7zGwHeaderOptionsKeepsUnknownHeaders(t *testing.T) {
	out := gwHeaderOptions(map[string]string{"content-type": "x", "x-other": "o"})
	if len(out) != 2 {
		t.Fatalf("got %v", out)
	}
	last, _ := out[1].(map[string]any)["header"].(map[string]any)
	if last["key"] != "x-other" || last["value"] != "o" {
		t.Errorf("last: %v", last)
	}
}

func TestL7zGwEncodeURIComponent(t *testing.T) {
	got, err := gwEncodeURIComponent("AZaz09 [`{@/é-_.!~*'()")
	want := "AZaz09%20%5B%60%7B%40%2F%C3%A9-_.!~*'()"
	if err != nil || got != want {
		t.Errorf("got %q %v, want %q", got, err, want)
	}
	if got, err := gwEncodeURIComponent("\xed\xa0\x80"); got != "" || err == nil || err.Error() != "URI malformed" {
		t.Errorf("lone surrogate: %q %v", got, err)
	}
	if got, _ := gwEncodeURIComponent("\x7f\xff"); got != "%7F%FF" {
		t.Errorf("high bytes: %q", got)
	}
}

func TestL7zGwLambdaMethodPathFromArn(t *testing.T) {
	m, p := gwLambdaMethodPath(map[string]any{"methodArn": "arn:aws:execute-api:us-east-1:123:api/stage/GET"})
	if m != "GET" || p != "/" {
		t.Errorf("no path: %q %q", m, p)
	}
	m, p = gwLambdaMethodPath(map[string]any{"methodArn": "arn:aws:execute-api:us-east-1:123:api/stage/POST/a/b"})
	if m != "POST" || p != "/a/b" {
		t.Errorf("with path: %q %q", m, p)
	}
	m, p = gwLambdaMethodPath(map[string]any{})
	if m != "*" || p != "/" {
		t.Errorf("empty: %q %q", m, p)
	}
}

func TestL7zGrpcExtAuthzForwardsBody(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	o.Gateway.PolicyMode = "full"
	o.Gateway.ReplayGuard = nil
	o.Gateway.Full = &GatewayFullPolicy{ParamsBody: true, Input: AuthorizeInput{
		StateStore: NewMemoryStateStore(),
		IsRevoked:  func(_, _ map[string]any) (bool, error) { return false, nil },
	}}
	fn, err := GatewayEnvoyGrpcExtAuthz(o.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	check := map[string]any{"attributes": map[string]any{"request": map[string]any{"http": map[string]any{
		"method": "POST", "path": "/orders", "host": "api.test", "body": `{"a":1}`,
		"headers": map[string]any{"pca-action": r.Headers["PCA-Action"]},
	}}}}
	out := fn(check)
	denied, _ := out["deniedResponse"].(map[string]any)
	body, _ := denied["body"].(string)
	if !strings.Contains(body, "not bound to this request") {
		t.Fatalf("body was not forwarded to the gateway: %v", out)
	}
}
