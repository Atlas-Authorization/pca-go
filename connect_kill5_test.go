package pca

import (
	"bytes"
	"math"
	"testing"
)

func TestConnK15xPctEncodeBoundaries(t *testing.T) {
	for _, c := range []struct{ in, extra, want string }{
		{"!", "", "!"},
		{" ", "", "%20"},
		{"~", "", "~"},
		{"\x7f", "", "%7F"},
		{"!#", "#", "!%23"},
		{"a~", "~", "a%7E"},
		{"!\"#'a", "\"#'", "!%22%23%27a"},
	} {
		if got := connPctEncode(c.in, c.extra); got != c.want {
			t.Errorf("connPctEncode(%q, %q) = %q, want %q", c.in, c.extra, got, c.want)
		}
	}
}

func TestConnK15xEncodeComponentKeepsExactlyTheUnreservedSet(t *testing.T) {
	const keep = "AZaz09-_.!~*'()"
	if got := connEncodeComponent(keep); got != keep {
		t.Errorf("unreserved characters were encoded: %q", got)
	}
	// the characters just outside each range
	if got := connEncodeComponent("@[`{/: +"); got != "%40%5B%60%7B%2F%3A%20%2B" {
		t.Errorf("neighbours of the ranges: %q", got)
	}
}

func TestConnK15xU16PrefixKeepsACompletePairAtTheCut(t *testing.T) {
	// U+10000 is D800 DC00: a cut right after the low half keeps the whole pair
	if got := connU16Prefix("\U00010000x", 2); got != "\U00010000" {
		t.Errorf("%q", got)
	}
}

func TestConnK15xExtractorNamesOnlyTheMissingFixedMembers(t *testing.T) {
	fixed := map[string]any{"a": "1", "b": "2"}
	js := ckExtractor(t, map[string]any{"method": "POST", "url": "https://h.example/a", "body": "json", "fixed": fixed})
	hdr := map[string]any{"content-type": "application/json"}
	_, err := js(map[string]any{"method": "POST", "url": "https://h.example/a", "headers": hdr, "body": `{"a":"1"}`})
	ckWant(t, err, "fixed member(s) b missing")
	form := ckExtractor(t, map[string]any{"method": "POST", "url": "https://h.example/a", "body": "form", "fixed": fixed})
	fh := map[string]any{"content-type": "application/x-www-form-urlencoded"}
	_, err = form(map[string]any{"method": "POST", "url": "https://h.example/a", "headers": fh, "body": "a=1"})
	ckWant(t, err, "fixed member(s) b missing")
	_, err = form(map[string]any{"method": "POST", "url": "https://h.example/a", "headers": fh, "body": "b=2"})
	ckWant(t, err, "fixed member(s) a missing")
}

func TestConnK15xWrapWithoutAnActiveKey(t *testing.T) {
	w, err := NewLocalKeyWrapper(map[string][]byte{"k": bytes.Repeat([]byte{3}, 32)}, "k")
	if err != nil {
		t.Fatal(err)
	}
	id, wrapped, err := w.Wrap(bytes.Repeat([]byte{1}, 32), []byte("aad"))
	if err != nil || id != "k" || len(wrapped) != 12+32+16 {
		t.Fatalf("a healthy wrap: %q %d %v", id, len(wrapped), err)
	}
	w.Destroy()
	id, wrapped, err = w.Wrap(bytes.Repeat([]byte{1}, 32), []byte("aad"))
	if err == nil || err.Error() != "no active key" || id != "" || wrapped != nil {
		t.Fatalf("no key is left: %q %v %v", id, wrapped, err)
	}
	k := ConnectionKey{AgentID: "a", Provider: "p", ConnectionID: "c"}
	if got, err := connEncryptField(w, k, "accessToken", "tok"); got != "" || err == nil || err.Error() != "no active key" {
		t.Fatalf("a failed wrap fails the encryption: %q %v", got, err)
	}
}

func TestConnK15xDecryptFieldRefusesWhatIsNotAnEnvelope(t *testing.T) {
	w, err := NewLocalKeyWrapper(map[string][]byte{"k": bytes.Repeat([]byte{3}, 32)}, "k")
	if err != nil {
		t.Fatal(err)
	}
	k := ConnectionKey{AgentID: "a", Provider: "p", ConnectionID: "c"}
	for _, v := range []string{"plain", "", "pca1.a.b", "pca1.a.b.c.d", "pcb1.a.b.c"} {
		if got, err := connDecryptField(w, k, "accessToken", v); got != "" || err == nil || err.Error() != "not an envelope" {
			t.Errorf("%q: %q %v", v, got, err)
		}
	}
}

func TestConnK15xVaultWithoutAStoreIsRefusedOutsideStrictMode(t *testing.T) {
	f := false
	v, err := NewTokenVault(TokenVaultOptions{Strict: &f})
	if v != nil || err == nil || err.Error() != "TokenVault requires a store" {
		t.Fatalf("%v %v", v, err)
	}
}

func TestConnK15xProxyCallStoreFailureOnTheUseRecord(t *testing.T) {
	e, p := ckProxyEnv(t, TokenVaultOptions{}, []string{"read"}, ckSame)
	fl := &n6sFlakyStore{inner: e.v.o.Store.(*InMemoryConnectionStore)}
	e.v.o.Store = fl
	if _, err := e.v.ProxyCall(p, ckReq, "google", nil); err != nil {
		t.Fatalf("a healthy proxy call: %v", err)
	}
	p2 := e.pcactn(t, "fetch", "api/1", map[string]any{"a": "x"})
	fl.failSet = true
	if _, err := e.v.ProxyCall(p2, ckReq, "google", nil); ckCode(err) != "store_error" {
		t.Fatalf("a failing use record: %v", err)
	}
}

func TestConnK15xFreshTokenTreatsANonFiniteClockAsExpired(t *testing.T) {
	v := &TokenVault{leeway: 30_000}
	a := &connAuthorized{provider: "p", connectionID: "c", now: math.NaN(), connection: &Connection{ExpiresAt: 1e15}}
	tok, refreshed, err := v.freshToken(a)
	if tok != nil || refreshed || ckCode(err) != "expired_no_refresh" {
		t.Fatalf("%v %v %v", tok, refreshed, err)
	}
}
