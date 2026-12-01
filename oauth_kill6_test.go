package pca

import (
	"net/url"
	"testing"
)

const p6xQuoteErr = "pca-oauth: WWW-Authenticate parameter value may not contain a quote or newline"

func TestP6xParseJSURLRejectsUnparseableAndSchemeless(t *testing.T) {
	for _, in := range []string{"http://[::1", "mailto:x@y.z", "foo", "https:///p"} {
		if u, ok := parseJSURL(in); ok || u != (jsURL{}) {
			t.Errorf("%q: %v %v", in, u, ok)
		}
	}
	if ResourceIdentifierProblem("http://[::1") != "resource identifier is not an absolute URL" {
		t.Fatal("unparseable resource")
	}
}

func TestP6xParseJSURLDefaultPortAndPath(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.com:443/x": "https://a.com",
		"http://a.com:80/x":   "http://a.com",
		"https://a.com:80/x":  "https://a.com:80",
		"http://a.com:443/x":  "http://a.com:443",
		"https://A.com:8443/": "https://a.com:8443",
	} {
		u, ok := parseJSURL(in)
		if !ok || u.origin != want {
			t.Errorf("%q: %v %v want %q", in, u, ok, want)
		}
	}
	u, ok := parseJSURL("https://a.com")
	if !ok || u.pathname != "/" {
		t.Fatalf("%v %v", u, ok)
	}
}

func TestP6xWWWAuthenticateBadParamsReturnEmpty(t *testing.T) {
	bad := "a\"b"
	for name, o := range map[string]WWWAuthOptions{
		"error_description": {ErrorDescription: bad},
		"hint":              {Hint: &bad},
	} {
		if s, err := WWWAuthenticate("https://a.com/p", o); s != "" || err == nil || err.Error() != p6xQuoteErr {
			t.Errorf("%s: %q %v", name, s, err)
		}
	}
}

type p6xOpaque struct{}

func TestP6xCheckResourceIndicatorReasonForUnencodableValue(t *testing.T) {
	r, err := CheckResourceIndicator([]any{p6xOpaque{}}, "a")
	const want = "resource indicator [{}] does not match audience \"a\""
	if err != nil || r.OK || r.Reason != want {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP6xCheckResourceIndicatorAcceptsStringSlice(t *testing.T) {
	r, err := CheckResourceIndicator([]string{"x", "a"}, "a")
	if err != nil || !r.OK || r.Matched != "a" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP6xBuildPcaGrantDetailRefusesUnencodableChainID(t *testing.T) {
	d, err := BuildPcaGrantDetail(PcaGrantDetailOptions{ChainIDs: []string{"\xed\xa0\x80"}})
	if d != nil || err == nil || err.Error() != "buildPcaGrantDetail: canonicalize: lone surrogate in string" {
		t.Fatalf("%v %v", d, err)
	}
}

func TestP6xPcaGrantRequestParamKeepsUnknownMembersSorted(t *testing.T) {
	got := PcaGrantRequestParam([]map[string]any{{"zzz": "y", "type": "pca_grant", "aaa": "x"}})
	raw, err := url.QueryUnescape(got)
	if err != nil || raw != `[{"type":"pca_grant","aaa":"x","zzz":"y"}]` {
		t.Fatalf("%q %v", raw, err)
	}
}
