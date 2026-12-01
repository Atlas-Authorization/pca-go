package pca

import (
	"encoding/base64"
	"math"
	"reflect"
	"testing"
)

func l14WbaKey(t *testing.T) (*KeyPair, string) {
	t.Helper()
	kp := killFixKey("l14-wba")
	raw, err := b64.DecodeString(kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	return kp, WebBotAuthJWKThumbprint(raw)
}

func l14SignIn(kp *KeyPair, keyid, url string, created float64) map[string]any {
	return map[string]any{"method": "GET", "url": url, "headers": map[string]any{}, "key": kp, "keyid": keyid, "created": created, "expiresInSec": 60.0}
}

func l14Opts(kp *KeyPair, keyid string) map[string]any {
	return map[string]any{"jwks": map[string]any{"keys": []any{map[string]any{"kid": keyid, "kty": "OKP", "crv": "Ed25519", "x": kp.Public}}}, "now": 1700000010.0}
}

func l14Req(url string, si, sg string) map[string]any {
	return map[string]any{"method": "GET", "url": url, "headers": map[string]any{"signature-input": si, "signature": sg}}
}

func l14Signed(t *testing.T, in map[string]any) (string, string) {
	t.Helper()
	out, err := WebBotAuthSign(in)
	if err != nil {
		t.Fatal(err)
	}
	return out["signatureInput"].(string), out["signature"].(string)
}

func TestL14WbaKeyPairAndNumber(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	want, _ := KeyPairFromSeed(seed)
	if k, err := wbaKeyPair(seed); err != nil || k.Public != want.Public {
		t.Fatalf("seed: %v %v", k, err)
	}
	if k, err := wbaKeyPair(map[string]any{"secretKey": seed}); err != nil || k.Public != want.Public {
		t.Fatalf("secretKey: %v %v", k, err)
	}
	const msg = "the signing key must be a KeyPair, a 32-byte seed or {secretKey: seed}"
	for name, key := range map[string]any{"map without secretKey": map[string]any{}, "string secretKey": map[string]any{"secretKey": "x"},
		"nil keypair": (*KeyPair)(nil), "number": 5} {
		if k, err := wbaKeyPair(key); err == nil || err.Error() != msg || k != nil {
			t.Fatalf("%s: %v %v", name, k, err)
		}
	}
	if f, err := wbaNumber(map[string]any{"k": nil}, "k", 7); err != nil || f != 7 {
		t.Fatalf("null: %v %v", f, err)
	}
	if f, err := wbaNumber(map[string]any{}, "k", 7); err != nil || f != 7 {
		t.Fatalf("absent: %v %v", f, err)
	}
	if f, err := wbaNumber(map[string]any{"k": "x"}, "k", 7); err == nil || err.Error() != "k must be a number" || f != 0 {
		t.Fatalf("not a number: %v %v", f, err)
	}
}

func TestL14WbaStructuredFieldScanners(t *testing.T) {
	if got := wbaSplitTopLevel(")a,b", ','); !reflect.DeepEqual(got, []string{")a", "b"}) {
		t.Fatalf("stray close paren: %q", got)
	}
	if got := wbaSplitTopLevel(`"a\"b",c`, ','); !reflect.DeepEqual(got, []string{`"a\"b"`, "c"}) {
		t.Fatalf("escaped quote: %q", got)
	}
	if got := wbaIndexTopLevel(`"a\"b"=c`, '='); got != 6 {
		t.Fatalf("index after an escaped quote: %d", got)
	}
	if got := wbaMatchingParen("a(b)", 0); got != -1 {
		t.Fatalf("not an open paren: %d", got)
	}
	if got := wbaMatchingParen(`("a\")")`, 0); got != 7 {
		t.Fatalf("escaped quote in a string: %d", got)
	}
	if got := wbaMatchingParen(`(")")`, 0); got != 4 {
		t.Fatalf("paren inside a string: %d", got)
	}
	if v, next, err := wbaReadSfString("", 0); err == nil || err.Error() != "expected a quoted string" || v != "" || next != 0 {
		t.Fatalf("empty: %q %d %v", v, next, err)
	}
	if v, next, err := wbaReadSfString(`"\`, 0); err == nil || err.Error() != "invalid escape in string" || v != "" || next != 0 {
		t.Fatalf("dangling backslash: %q %d %v", v, next, err)
	}
	if v, err := wbaParseParamValue("?0"); err != nil || v != false {
		t.Fatalf("?0: %v %v", v, err)
	}
	if _, err := wbaParseParams("abc"); err == nil || err.Error() != `expected parameters to start with ";"` {
		t.Fatalf("no leading semicolon: %v", err)
	}
	if got, err := wbaParseParams(";a;;b"); err != nil || !reflect.DeepEqual(got, map[string]any{"a": true, "b": true}) {
		t.Fatalf("valueless parameters: %v %v", got, err)
	}
	if _, err := wbaParseSignatureInput(`sig=("x";key="a\n");created=1`); err == nil {
		t.Fatal("an invalid escape in a key parameter must refuse")
	}
	if _, err := wbaNormalizeHeaders([]wbaKV{{"a", []any{1.0}}}); err == nil || err.Error() != "x.trim is not a function" {
		t.Fatalf("non-string list member: %v", err)
	}
}

func TestL14WbaURLs(t *testing.T) {
	if u, err := wbaParseURL(5); err == nil || err.Error() != "Invalid URL" || u != nil {
		t.Fatalf("non-string: %v %v", u, err)
	}
	for _, bad := range []string{"mailto:a@b.c", "file:///etc/x", "data:text/plain,x"} {
		if u, err := wbaParseURL(bad); err == nil || u != nil {
			t.Fatalf("%s must be refused: %v", bad, u)
		}
	}
	href := func(s string) (string, error) {
		u, err := wbaParseURL(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		return u.href()
	}
	if h, err := href("http://h/#x!"); err != nil || h != "http://h/#x!" {
		t.Fatalf("fragment: %q %v", h, err)
	}
	if h, err := href("http://h/p@x"); err != nil || h != "http://h/p@x" {
		t.Fatalf("an @ in the path is not a credential: %q %v", h, err)
	}
	if h, err := href("http://u@h/"); err == nil || err.Error() != "a URL with credentials is not supported" || h != "" {
		t.Fatalf("credentials: %q %v", h, err)
	}
	if u, err := wbaParseURL("http:@h/"); err == nil && !u.creds {
		t.Fatal("an @ right after the scheme is a credential marker")
	}
	if got := wbaPct("\x7f", ""); got != "%7F" {
		t.Fatalf("DEL: %q", got)
	}
	if got := wbaPct("a b", ""); got != "a%20b" {
		t.Fatalf("space: %q", got)
	}
	ctx, err := wbaBuildContext("get", "http://h", nil)
	if err != nil || ctx.path != "/" || ctx.query != "?" || ctx.method != "GET" {
		t.Fatalf("context: %+v %v", ctx, err)
	}
}

func TestL14WbaComponents(t *testing.T) {
	if v, err := wbaDictionaryMember(`a="1", b="2"`, "b", "h"); err != nil || v != `"2"` {
		t.Fatalf("second member: %q %v", v, err)
	}
	if v, err := wbaDictionaryMember(`b=1`, "b", "h"); err == nil || v != "" {
		t.Fatalf("not a string: %q %v", v, err)
	}
	if v, err := wbaDictionaryMember(`b="2" ;x`, "b", "h"); err == nil || err.Error() != `member "b" of "h" is not in canonical form` || v != "" {
		t.Fatalf("not canonical: %q %v", v, err)
	}
	if _, err := wbaDictionaryMember(`a="1"`, "z", "h"); err == nil || err.Error() != `"h" has no dictionary member "z"` {
		t.Fatalf("absent member: %v", err)
	}
	if v, err := wbaDeriveComponent(wbaComponent{id: "@target-uri"}, &wbaCtx{rawURL: "nope"}); err == nil || v != "" {
		t.Fatalf("bad target uri: %q %v", v, err)
	}
	if v, err := wbaDeriveComponent(wbaComponent{id: "x-y"}, &wbaCtx{headers: map[string]string{}}); err == nil || err.Error() != `covered header "x-y" is absent from the request` || v != "" {
		t.Fatalf("absent header: %q %v", v, err)
	}
	if _, err := wbaIterStrings([]any{1.0}, "w"); err == nil || err.Error() != "w must hold strings" {
		t.Fatalf("non-string member: %v", err)
	}
}

func TestL14WbaSignInputs(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	if _, err := WebBotAuthSign(nil); err == nil || err.Error() != "Cannot read properties of null (reading 'label')" {
		t.Fatalf("nil input: %v", err)
	}
	for name, edit := range map[string]func(map[string]any){
		"coverHeaders": func(in map[string]any) { in["coverHeaders"] = 5.0 },
		"strings":      func(in map[string]any) { in["coverHeaders"] = []any{1.0} },
		"created":      func(in map[string]any) { in["created"] = "x" },
		"expires":      func(in map[string]any) { in["expiresInSec"] = "x" },
	} {
		in := l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
		edit(in)
		if _, err := WebBotAuthSign(in); err == nil {
			t.Fatalf("%s must refuse", name)
		}
	}
	in := l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["created"] = "x"
	if _, err := WebBotAuthSign(in); err.Error() != "created must be a number" {
		t.Fatalf("created: %v", err)
	}
	in = l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["expiresInSec"] = "x"
	if _, err := WebBotAuthSign(in); err.Error() != "expiresInSec must be a number" {
		t.Fatalf("expires: %v", err)
	}
	in = l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["coverHeaders"] = 5.0
	if _, err := WebBotAuthSign(in); err.Error() != "coverHeaders is not iterable" {
		t.Fatalf("coverHeaders: %v", err)
	}
	// an explicit null components list is the default components, and the query is not added
	in = l14SignIn(kp, keyid, "https://example.com/a?x=1", 1700000000)
	in["components"] = nil
	out, err := WebBotAuthSign(in)
	if err != nil || !reflect.DeepEqual(out["covered"], []any{"@authority", "@method", "@path"}) {
		t.Fatalf("null components: %v %v", out, err)
	}
	// @query is added once however many question marks the URL holds
	out, err = WebBotAuthSign(l14SignIn(kp, keyid, "https://example.com/a?x=1?y=2", 1700000000))
	if err != nil || !reflect.DeepEqual(out["covered"], []any{"@authority", "@method", "@path", "@query"}) {
		t.Fatalf("query: %v %v", out, err)
	}
}

func TestL14WbaReplayCacheFull(t *testing.T) {
	c := NewWebBotAuthMemoryReplayCache(1)
	if ok, err := c.Claim("a", 100, 0); !ok || err != nil {
		t.Fatalf("first: %v %v", ok, err)
	}
	if ok, err := c.Claim("b", 100, 0); ok || err == nil {
		t.Fatalf("a full cache must fail closed: %v %v", ok, err)
	}
}

func TestL14WbaJwksValidityWindowUsesTheSkew(t *testing.T) {
	jwks := map[string]any{"keys": []any{map[string]any{"kid": "k", "kty": "OKP", "crv": "Ed25519", "x": "AAAA", "exp": 100.0}}}
	if x, found, err := wbaResolveFromJwks("k", jwks, 100, 10); err != nil || !found || x != "AAAA" {
		t.Fatalf("within skew: %q %v %v", x, found, err)
	}
	if _, found, _ := wbaResolveFromJwks("k", jwks, 111, 10); found {
		t.Fatal("past exp plus skew must not resolve")
	}
}

func TestL14WbaVerify(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a?x=1"
	si, sg := l14Signed(t, l14SignIn(kp, keyid, url, 1700000000))
	opts := l14Opts(kp, keyid)
	if r := WebBotAuthVerify(l14Req(url, si, sg), opts); r["valid"] != true || r["keyid"] != keyid || r["label"] != WebBotAuthDefaultSignatureLabel {
		t.Fatalf("baseline: %v", r)
	}
	if r := WebBotAuthVerify(l14Req(url, si, sg), l14Opts(kp, keyid)); r["created"] == nil || r["expires"] == nil {
		t.Fatalf("created and expires are reported: %v", r)
	}
	// two signatures with the web-bot-auth tag: the first is chosen
	inA, inB := l14SignIn(kp, keyid, url, 1700000000), l14SignIn(kp, keyid, url, 1700000001)
	inA["label"], inB["label"] = "a", "b"
	siA, sgA := l14Signed(t, inA)
	siB, sgB := l14Signed(t, inB)
	if r := WebBotAuthVerify(l14Req(url, siA+", "+siB, sgA+", "+sgB), l14Opts(kp, keyid)); r["valid"] != true || r["label"] != "a" {
		t.Fatalf("first match: %v", r)
	}
	// a query that the signature does not cover, even when the URL starts with it
	siN, sgN := l14Signed(t, l14SignIn(kp, keyid, "https://example.com/a", 1700000000))
	r, err := wbaVerify(l14Req("?a=1", siN, sgN), l14Opts(kp, keyid))
	if err != nil || r["valid"] != false || r["reason"] != "@query is not a covered component" {
		t.Fatalf("query at index 0: %v %v", r, err)
	}
	// errors that are returned, not reported
	bad := l14Opts(kp, keyid)
	bad["now"] = "x"
	if _, err := wbaVerify(l14Req(url, si, sg), bad); err == nil || err.Error() != "now must be a number" {
		t.Fatalf("now: %v", err)
	}
	if _, err := wbaVerify(map[string]any{"headers": map[string]any{"signature-input": 5.0}}, l14Opts(kp, keyid)); err == nil {
		t.Fatal("a non-string header must be an error")
	}
	bad = l14Opts(kp, keyid)
	bad["jwks"] = map[string]any{"keys": "x"}
	if _, err := wbaVerify(l14Req(url, si, sg), bad); err == nil {
		t.Fatal("jwks without a key list must be an error")
	}
	bad = l14Opts(kp, keyid)
	bad["replayCache"] = "bad"
	if _, err := wbaVerify(l14Req(url, si, sg), bad); err == nil || err.Error() != "opts.replayCache.claim is not a function" {
		t.Fatalf("replay cache type: %v", err)
	}
}

func TestL14WbaVerifyReplayIdentity(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a"
	siA, sgA := l14Signed(t, l14SignIn(kp, keyid, url, 1700000000))
	siB, sgB := l14Signed(t, l14SignIn(kp, keyid, url, 1700000001))
	opts := l14Opts(kp, keyid)
	opts["replayCache"] = NewWebBotAuthMemoryReplayCache()
	if r := WebBotAuthVerify(l14Req(url, siA, sgA), opts); r["valid"] != true {
		t.Fatalf("first: %v", r)
	}
	if r := WebBotAuthVerify(l14Req(url, siA, sgA), opts); r["valid"] != false || r["reason"] != "replayed signature" {
		t.Fatalf("same signature again: %v", r)
	}
	if r := WebBotAuthVerify(l14Req(url, siB, sgB), opts); r["valid"] != true {
		t.Fatalf("a different signature without a nonce is its own claim: %v", r)
	}
	// with a nonce, the nonce is the identity
	inN1, inN2 := l14SignIn(kp, keyid, url, 1700000002), l14SignIn(kp, keyid, url, 1700000003)
	inN1["nonce"], inN2["nonce"] = "n1", "n1"
	siN1, sgN1 := l14Signed(t, inN1)
	siN2, sgN2 := l14Signed(t, inN2)
	if r := WebBotAuthVerify(l14Req(url, siN1, sgN1), opts); r["valid"] != true || r["nonce"] != "n1" {
		t.Fatalf("nonce first: %v", r)
	}
	if r := WebBotAuthVerify(l14Req(url, siN2, sgN2), opts); r["valid"] != false || r["reason"] != "replayed signature" {
		t.Fatalf("same nonce: %v", r)
	}
}

func TestL14WbaVerifyWithoutCreated(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a"
	params := `("@authority" "@method" "@path");keyid="` + keyid + `";alg="` + WebBotAuthAlg + `";expires=1700000060;tag="` + WebBotAuthTag + `"`
	base := "\"@authority\": example.com\n\"@method\": GET\n\"@path\": /a\n\"@signature-params\": " + params
	si := "sig1=" + params
	sg := "sig1=:" + base64.StdEncoding.EncodeToString(kp.Sign([]byte(base))) + ":"
	r := WebBotAuthVerify(l14Req(url, si, sg), l14Opts(kp, keyid))
	if r["valid"] != false || r["reason"] != "missing created parameter (needed to bound the signature lifetime)" {
		t.Fatalf("lifetime needs created: %v", r)
	}
	opts := l14Opts(kp, keyid)
	opts["maxLifetimeSec"] = math.Inf(1)
	r = WebBotAuthVerify(l14Req(url, si, sg), opts)
	if _, has := r["created"]; r["valid"] != true || has || r["expires"] == nil {
		t.Fatalf("no created reported: %v", r)
	}
}

func TestL14WbaProofExpectedWithoutDigestIsAnError(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	g := killFixGrant(t)
	in := l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["pcactn"] = killFixPCActn(t, g, killAction{})
	out, err := WebBotAuthSignWithProof(in)
	if err != nil {
		t.Fatal(err)
	}
	req := map[string]any{"method": "GET", "url": "https://example.com/a", "headers": out["headers"]}
	opts := l14Opts(kp, keyid)
	if r, err := WebBotAuthVerifyWithProof(req, opts); err != nil || r["valid"] != true || r["pcactn"] == nil {
		t.Fatalf("proof baseline: %v %v", r, err)
	}
	opts["expectedPCActn"] = math.NaN()
	if _, err := WebBotAuthVerifyWithProof(req, opts); err == nil {
		t.Fatal("an expected PCActn with no canonical digest must be an error")
	}
}
