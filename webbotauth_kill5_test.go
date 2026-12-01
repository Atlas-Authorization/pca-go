package pca

import (
	"math"
	"reflect"
	"testing"
)

func TestP2xWbaKeyPairRefusesNilKeyPair(t *testing.T) {
	if kp, err := wbaKeyPair((*KeyPair)(nil)); err == nil || kp != nil {
		t.Fatalf("%v %v", kp, err)
	}
}

func TestP2xWbaScannersHonourEscapesAndUnbalancedParens(t *testing.T) {
	if got := wbaSplitTopLevel("\"a\\\"b\";c", ';'); !reflect.DeepEqual(got, []string{"\"a\\\"b\"", "c"}) {
		t.Errorf("split over an escaped quote: %q", got)
	}
	if got := wbaSplitTopLevel(")a;b", ';'); !reflect.DeepEqual(got, []string{")a", "b"}) {
		t.Errorf("split after a stray close paren: %q", got)
	}
	if got := wbaIndexTopLevel("\"a\\\"b\"=1", '='); got != 6 {
		t.Errorf("index over an escaped quote: %d", got)
	}
	if got := wbaIndexTopLevel(")=1", '='); got != 1 {
		t.Errorf("index after a stray close paren: %d", got)
	}
	if wbaMatchingParen("", 0) != -1 || wbaMatchingParen("x", 0) != -1 || wbaMatchingParen("(a)", 0) != 2 {
		t.Error("matching paren")
	}
}

func TestP2xWbaReadSfString(t *testing.T) {
	cases := []struct {
		in   string
		val  string
		next int
		err  string
	}{
		{"x", "", 0, "expected a quoted string"},
		{"", "", 0, "expected a quoted string"},
		{"\"\\\"", "", 0, "unterminated string"},
		{"\"abc", "", 0, "unterminated string"},
		{"\"\\x\"", "", 0, "invalid escape in string"},
		{"\"a\\\"b\"", "a\"b", 6, ""},
		{"\"a\\\\b\"", "a\\b", 6, ""},
	}
	for _, c := range cases {
		v, n, err := wbaReadSfString(c.in, 0)
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if v != c.val || n != c.next || msg != c.err {
			t.Errorf("%q: %q %d %q", c.in, v, n, msg)
		}
	}
}

func TestP2xWbaParamValues(t *testing.T) {
	for in, want := range map[string]any{"": true, "?1": true, "?0": false, "7": 7.0, "tok": "tok"} {
		if got, err := wbaParseParamValue(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	got, err := wbaParseParams(";foo;b=1")
	if err != nil || !reflect.DeepEqual(got, map[string]any{"foo": true, "b": 1.0}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP2xWbaSignatureInputKeepsEveryComponent(t *testing.T) {
	in, err := wbaParseSignatureInput(`sig1=("@method" "@path" "x-a");created=1`)
	if err != nil || len(in) != 1 {
		t.Fatalf("%v %v", in, err)
	}
	ids := []string{}
	for _, c := range in[0].comps {
		ids = append(ids, c.id)
	}
	if !reflect.DeepEqual(ids, []string{"@method", "@path", "x-a"}) {
		t.Fatalf("%v", ids)
	}
}

func TestP2xWbaEntriesOfAStringAreIndexedFromZero(t *testing.T) {
	e := wbaEntries("ab")
	if len(e) != 2 || e[0].k != "0" || e[0].v != "a" || e[1].k != "1" || e[1].v != "b" {
		t.Fatalf("%v", e)
	}
}

func TestP2xWbaParseURLFragment(t *testing.T) {
	u, err := wbaParseURL("https://h/p?q=1#frag")
	if err != nil || u.fragment == nil || *u.fragment != "frag" {
		t.Fatalf("%v %v", u, err)
	}
}

func TestP2xWbaDictionaryMember(t *testing.T) {
	if v, err := wbaDictionaryMember(`a="x";y=1, b="z"`, "a", "h"); err != nil || v != `"x";y=1` {
		t.Errorf("valid: %q %v", v, err)
	}
	if v, err := wbaDictionaryMember(`a="x";B`, "a", "h"); err == nil || err.Error() != `member "a" of "h" is not in canonical form` || v != "" {
		t.Errorf("non canonical: %q %v", v, err)
	}
	if v, err := wbaDictionaryMember(`b="x"`, "a", "h"); err == nil || err.Error() != `"h" has no dictionary member "a"` || v != "" {
		t.Errorf("missing: %q %v", v, err)
	}
}

func TestP2xWbaIterAnyOfAString(t *testing.T) {
	if got, err := wbaIterAny("ab"); err != nil || !reflect.DeepEqual(got, []any{"a", "b"}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP2xWbaReplayCacheKeepsLiveEntriesWhenNotFull(t *testing.T) {
	c := NewWebBotAuthMemoryReplayCache(100)
	if ok, err := c.Claim("a", 10, 0); !ok || err != nil {
		t.Fatalf("first: %v %v", ok, err)
	}
	// a later clock reading must not forget an entry that was live at an earlier one while there is room
	if ok, err := c.Claim("z", 100, 50); !ok || err != nil {
		t.Fatalf("second: %v %v", ok, err)
	}
	if ok, err := c.Claim("a", 10, 0); ok || err != nil {
		t.Fatalf("a replay at the earlier time must be refused: %v %v", ok, err)
	}
}

func TestP2xWbaJwksBounds(t *testing.T) {
	jwk := func(extra map[string]any) any {
		m := map[string]any{"kid": "k", "kty": "OKP", "crv": "Ed25519", "x": "AAAA"}
		for k, v := range extra {
			m[k] = v
		}
		return map[string]any{"keys": []any{m}}
	}
	if x, found, err := wbaResolveFromJwks("k", jwk(map[string]any{"nbf": 110.0}), 100, 10); err != nil || !found || x != "AAAA" {
		t.Errorf("nbf exactly at now+skew: %q %v %v", x, found, err)
	}
	if _, found, _ := wbaResolveFromJwks("k", jwk(map[string]any{"nbf": 111.0}), 100, 10); found {
		t.Error("nbf after now+skew resolved")
	}
	for name, extra := range map[string]map[string]any{
		"nbf text":  {"nbf": "x"},
		"nbf NaN":   {"nbf": math.NaN()},
		"nbf -Inf":  {"nbf": math.Inf(-1)},
		"exp +Inf":  {"exp": math.Inf(1)},
		"exp NaN":   {"exp": math.NaN()},
		"exp text":  {"exp": "x"},
		"exp -Inf":  {"exp": math.Inf(-1)},
		"nbf +Inf":  {"nbf": math.Inf(1)},
		"exp float": {"exp": 80.0},
	} {
		if x, found, err := wbaResolveFromJwks("k", jwk(extra), 100, 10); found || x != "" || err != nil {
			t.Errorf("%s: %q %v %v", name, x, found, err)
		}
	}
	if x, found, err := wbaResolveFromJwks("other", jwk(nil), 100, 10); found || x != "" || err != nil {
		t.Errorf("no match: %q %v %v", x, found, err)
	}
	if x, found, err := wbaResolveFromJwks("k", map[string]any{"keys": []any{nil}}, 100, 10); err == nil || err.Error() != "Cannot read properties of null (reading 'kid')" || found || x != "" {
		t.Errorf("null entry: %q %v %v", x, found, err)
	}
}

type p2xKeyRecorder struct{ key string }

func (c *p2xKeyRecorder) Claim(key string, until, now float64) (bool, error) {
	c.key = key
	return true, nil
}

// A nonce, when the signature carries one, is the replay identity instead of the signature bytes.
func TestP2xWbaReplayIdentityIsTheNonce(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a"
	in := l14SignIn(kp, keyid, url, 1700000000)
	in["nonce"] = "n1"
	si, sg := l14Signed(t, in)
	rec := &p2xKeyRecorder{}
	opts := l14Opts(kp, keyid)
	opts["replayCache"] = rec
	if r := WebBotAuthVerify(l14Req(url, si, sg), opts); r["valid"] != true {
		t.Fatalf("%v", r)
	}
	if rec.key != keyid+"|n1" {
		t.Fatalf("claim key %q", rec.key)
	}
}

func TestP2xWbaVerifyMoreOptionErrors(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a"
	si, sg := l14Signed(t, l14SignIn(kp, keyid, url, 1700000000))
	cases := map[string]struct {
		edit func(req, opts map[string]any)
		want string
	}{
		"now":            {func(req, opts map[string]any) { opts["now"] = "x" }, "now must be a number"},
		"clockSkewSec":   {func(req, opts map[string]any) { opts["clockSkewSec"] = "x" }, "clockSkewSec must be a number"},
		"maxLifetimeSec": {func(req, opts map[string]any) { opts["maxLifetimeSec"] = "x" }, "maxLifetimeSec must be a number"},
		"header value":   {func(req, opts map[string]any) { req["headers"] = map[string]any{"x": 5.0} }, "v.trim is not a function"},
	}
	for name, c := range cases {
		req := l14Req(url, si, sg)
		opts := l14Opts(kp, keyid)
		c.edit(req, opts)
		r, err := wbaVerify(req, opts)
		if err == nil || err.Error() != c.want || r != nil {
			t.Errorf("%s: %v %v", name, r, err)
		}
	}
}

func TestP2xWbaSignAndProofErrors(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	in := l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["keyid"] = 5.0
	if out, err := WebBotAuthSign(in); err == nil || err.Error() != "s.replace is not a function" || out != nil {
		t.Errorf("sign: %v %v", out, err)
	}
	in["pcactn"] = map[string]any{"a": "b"}
	if out, err := WebBotAuthSignWithProof(in); err == nil || err.Error() != "s.replace is not a function" || out != nil {
		t.Errorf("sign with proof: %v %v", out, err)
	}
	if h, err := WebBotAuthProofHeaders(math.NaN()); err == nil || err.Error() != "canonicalize: unsupported type" || h != nil {
		t.Errorf("proof headers: %v %v", h, err)
	}
	if out, err := WebBotAuthSignWithProof(nil); err == nil || err.Error() != "Cannot read properties of null (reading 'pcactn')" || out != nil {
		t.Errorf("nil input: %v %v", out, err)
	}
}
