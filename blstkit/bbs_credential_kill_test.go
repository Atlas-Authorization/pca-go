package blstkit

import (
	"bytes"
	"encoding/json"
	"math/big"
	"testing"
)

func TestBbsCredKillEncodeAttribute(t *testing.T) {
	got, err := encodeAttribute("a", "b\x00c")
	if err != nil || !bytes.Equal(got, []byte("a\x00b\x00c")) {
		t.Fatalf("encodeAttribute = %q %v", got, err)
	}
	if got, err = encodeAttribute("a\x01", "v"); err != nil || !bytes.Equal(got, []byte("a\x01\x00v")) {
		t.Fatalf("a name with SOH is legal: %q %v", got, err)
	}
	for _, name := range []string{"\x00", "a\x00b"} {
		got, err = encodeAttribute(name, "v")
		if got != nil {
			t.Fatal("output despite a NUL in the name")
		}
		bkErr(t, err, "attribute name must not contain NUL")
	}
}

func TestBbsCredKillTextEncode(t *testing.T) {
	fffd := "\xef\xbf\xbd"
	for in, want := range map[string]string{
		"":                                  "",
		"abcdef":                            "abcdef",
		"\xed\xa0\x80":                      fffd,
		"\xed\xbf\xbf":                      fffd,
		"\xed\xa0\x80abc":                   fffd + "abc",
		"x\xed\xa0\x80y\xed\xbf\xbfz":       "x" + fffd + "y" + fffd + "z",
		"\xed\xa0":                          "\xed\xa0",
		"\xed\x9f\xbf":                      "\xed\x9f\xbf",
		"\xed\xc0\x80":                      "\xed\xc0\x80",
		"\xee\xa0\x80":                      "\xee\xa0\x80",
		"\xc3\xa9!":                         "\xc3\xa9!",
		"\xed\xa0\x80\xed\xa0\x80":          fffd + fffd,
		"\xed\xa0\x80\xed\xa0\x80\xed\xa0":  fffd + fffd + "\xed\xa0",
	} {
		if got := textEncode(in); !bytes.Equal(got, []byte(want)) {
			t.Fatalf("textEncode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBbsCredKillAttrParsing(t *testing.T) {
	good := map[string]any{"index": json.Number("4"), "name": "n", "value": "v"}
	if a, ok := attrOf(good); !ok || a.index != 4 || a.name != "n" || a.value != "v" {
		t.Fatalf("good attribute: %+v %v", a, ok)
	}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for name, v := range map[string]any{
		"not an object":   "x",
		"name missing":    with("name", nil),
		"value missing":   with("value", nil),
		"index missing":   with("index", nil),
		"name not string": with("name", 5),
		"value not str":   with("value", 5),
		"index not num":   with("index", 5),
		"index fraction":  with("index", json.Number("1.5")),
		"index junk":      with("index", json.Number("x")),
	} {
		if a, ok := attrOf(v); ok || a != (bbsAttr{}) {
			t.Fatalf("%s: accepted (%+v)", name, a)
		}
	}
	if l, ok := attrsOf("x"); ok || l != nil {
		t.Fatal("a non-list must be refused")
	}
	if l, ok := attrsOf([]any{good, "x"}); ok || l != nil {
		t.Fatal("a list with a bad entry must be refused")
	}
	if l, ok := attrsOf([]any{good, good}); !ok || len(l) != 2 {
		t.Fatal("a good list")
	}
	if out, err := encodeAll([]bbsAttr{{0, "a", "b"}, {1, "c\x00", "d"}}); err == nil || out != nil {
		t.Fatalf("encodeAll must refuse a NUL name: %v %v", out, err)
	}
}

func TestBbsCredKillCapabilityAttributes(t *testing.T) {
	for name, c := range map[string]map[string]any{
		"no issuer":      {"holder": "h"},
		"no holder":      {"issuer": "i"},
		"issuer number":  {"issuer": 5, "holder": "h"},
		"holder number":  {"issuer": "i", "holder": 5},
	} {
		out, err := BbsCapabilityAttributes(c)
		if out != nil {
			t.Fatalf("%s: output", name)
		}
		bkErr(t, err, "capability issuer and holder must be strings")
	}
	out, err := BbsCapabilityAttributes(map[string]any{"issuer": "i", "holder": "h",
		"caveats": []any{map[string]any{"at": 5}, map[string]any{"type": "t"}}})
	if err != nil || len(out) != 4 {
		t.Fatalf("attributes: %v %v", out, err)
	}
	if m := out[2].(map[string]any); m["name"] != "cav:0:undefined" || m["index"] != json.Number("2") {
		t.Fatalf("a caveat without a type is named undefined: %v", m)
	}
	if m := out[3].(map[string]any); m["name"] != "cav:1:t" || m["value"] != `{"type":"t"}` || m["index"] != json.Number("3") {
		t.Fatalf("second caveat: %v", m)
	}
	out, err = BbsCapabilityAttributes(map[string]any{"issuer": "i", "holder": "h", "caveats": []any{map[string]any{"type": 5}}})
	if out != nil {
		t.Fatal("output despite a non-string caveat type")
	}
	bkErr(t, err, "caveat type must be a string")
	out, err = BbsCapabilityAttributes(map[string]any{"issuer": "i", "holder": "h",
		"caveats": []any{map[string]any{"type": "t", "x": "\xed\xa0\x80"}}})
	if err == nil || out != nil {
		t.Fatalf("a caveat with no canonical form must be refused: %v %v", out, err)
	}
}

func TestBbsCredKillIssueErrors(t *testing.T) {
	sk, pk := bkKey(t, 5)
	c := map[string]any{"issuer": "i", "holder": "h"}
	if cred, err := BbsIssueCapabilityCredential(map[string]any{"holder": "h"}, sk, pk, nil); err == nil || cred != nil {
		t.Fatal("a bad capability must be refused")
	}
	nul := map[string]any{"issuer": "i", "holder": "h", "caveats": []any{map[string]any{"type": "a\x00b"}}}
	cred, err := BbsIssueCapabilityCredential(nul, sk, pk, nil)
	if cred != nil {
		t.Fatal("credential despite a NUL in an attribute name")
	}
	bkErr(t, err, "attribute name must not contain NUL")
	cred, err = BbsIssueCapabilityCredential(c, new(big.Int), pk, nil)
	if cred != nil {
		t.Fatal("credential from a zero key")
	}
	bkErr(t, err, "bbs: secret key is zero")
}

// bcPres issues a credential for a capability with one caveat and presents the named attributes.
func bcPres(t *testing.T, hdr, ph []byte, disclose []string) (map[string]any, map[string]any, []byte) {
	t.Helper()
	sk, pk := bkKey(t, 7)
	c := map[string]any{"issuer": "iss-key", "holder": "sub-key", "caveats": []any{map[string]any{"type": "expires", "at": 5}}}
	cred, err := BbsIssueCapabilityCredential(c, sk, pk, hdr)
	if err != nil {
		t.Fatal(err)
	}
	pres, err := BbsPresentCredential(cred, disclose, ph)
	if err != nil {
		t.Fatal(err)
	}
	return cred, pres, pk
}

func TestBbsCredKillVerifyCredentialShape(t *testing.T) {
	// an empty header makes a missing or undecodable header indistinguishable from the real one unless it is refused
	cred, _, _ := bcPres(t, []byte{}, nil, nil)
	if !BbsVerifyCredential(cred) {
		t.Fatal("the credential must verify")
	}
	for name, c := range map[string]map[string]any{
		"header missing":      prWith(cred, "header", nil),
		"header not a string": prWith(cred, "header", 5),
		"header undecodable":  prWith(cred, "header", "!!!"),
		"key missing":         prWith(cred, "issuerPublicKey", nil),
		"signature missing":   prWith(cred, "signature", nil),
		"attributes bad":      prWith(cred, "attributes", "x"),
	} {
		if BbsVerifyCredential(c) {
			t.Fatalf("%s: verified", name)
		}
	}
}

func TestBbsCredKillSameDisclosure(t *testing.T) {
	a, b := bbsAttr{0, "iss", "x"}, bbsAttr{2, "cav", "y"}
	if !sameDisclosure([]bbsAttr{a, b}, []bbsAttr{b, a}) || !sameDisclosure([]bbsAttr{b, a}, []bbsAttr{a, b}) {
		t.Fatal("order must not matter")
	}
	if !sameDisclosure(nil, nil) {
		t.Fatal("two empty sets are the same")
	}
	if sameDisclosure([]bbsAttr{a}, nil) || sameDisclosure(nil, []bbsAttr{a}) {
		t.Fatal("different sizes")
	}
	if sameDisclosure([]bbsAttr{a, b}, []bbsAttr{a, {2, "cav", "z"}}) || sameDisclosure([]bbsAttr{a}, []bbsAttr{{1, "iss", "x"}}) {
		t.Fatal("different content")
	}
}

func TestBbsCredKillPresentationShape(t *testing.T) {
	_, pres, pk := bcPres(t, []byte{}, nil, []string{"iss", "cav:0:expires"})
	if !BbsVerifyPresentation(pres, nil) {
		t.Fatal("the presentation must verify")
	}
	_, other := bkKey(t, 8)
	for name, p := range map[string]map[string]any{
		"header missing":          prWith(pres, "header", nil),
		"header undecodable":      prWith(pres, "header", "!!!"),
		"key undecodable":         prWith(pres, "issuerPublicKey", "!!!"),
		"proof missing":           prWith(pres, "proof", nil),
		"ph undecodable":          prWith(pres, "presentationHeader", "!!!"),
		"count missing":           prWith(pres, "messageCount", nil),
		"count junk":              prWith(pres, "messageCount", json.Number("abc")),
		"count equals an index":   prWith(pres, "messageCount", json.Number("2")),
		"disclosed not a list":    prWith(pres, "disclosed", "x"),
		"disclosed has a NUL":     prWith(pres, "disclosed", []any{map[string]any{"index": json.Number("0"), "name": "a\x00b", "value": "v"}}),
		"claimed key is another":  prWith(pres, "issuerPublicKey", b64u.EncodeToString(other)),
	} {
		if BbsVerifyPresentation(p, nil) {
			t.Fatalf("%s: verified", name)
		}
	}
	if !BbsVerifyPresentation(prWith(pres, "messageCount", json.Number("3")), nil) {
		t.Fatal("a count above every disclosed index is fine")
	}
	// the pinned key must be the one the presentation claims, even if the proof verifies under the pinned one
	if BbsVerifyPresentation(prWith(pres, "issuerPublicKey", b64u.EncodeToString(other)), &BbsPresentOptions{PublicKey: pk}) {
		t.Fatal("a claimed key that differs from the pinned key must be refused")
	}
	if BbsVerifyPresentation(pres, &BbsPresentOptions{PublicKey: other}) {
		t.Fatal("another pinned key must be refused")
	}
	if !BbsVerifyPresentation(pres, &BbsPresentOptions{PublicKey: pk}) {
		t.Fatal("the pinned key verifies")
	}
	// an empty non-nil pinned header skips the claimed-header comparison
	if !BbsVerifyPresentation(prWith(pres, "presentationHeader", "AA"), &BbsPresentOptions{PresentationHeader: []byte{}}) {
		t.Fatal("an empty pinned header is not compared with the claimed one")
	}
	// pinned disclosures: the same set in another order passes, a different one fails
	shown := pres["disclosed"].([]any)
	rev := []any{shown[1], shown[0]}
	if !BbsVerifyPresentation(pres, &BbsPresentOptions{Disclosed: rev}) {
		t.Fatal("the same disclosure in another order must pass")
	}
	if BbsVerifyPresentation(pres, &BbsPresentOptions{Disclosed: shown[:1]}) {
		t.Fatal("a smaller pinned disclosure must fail")
	}
	// the presentation may list its disclosures in any order
	if !BbsVerifyPresentation(prWith(pres, "disclosed", rev), nil) {
		t.Fatal("disclosures in descending order must verify")
	}
}

func TestBbsCredKillPresentationHeaderPin(t *testing.T) {
	_, pres, _ := bcPres(t, []byte("hdr"), []byte{7}, []string{"iss"})
	if !BbsVerifyPresentation(pres, &BbsPresentOptions{PresentationHeader: []byte{7}}) {
		t.Fatal("a matching pinned header")
	}
	if BbsVerifyPresentation(prWith(pres, "presentationHeader", "CA"), &BbsPresentOptions{PresentationHeader: []byte{7}}) {
		t.Fatal("a claimed header that differs from the pinned one must be refused")
	}
}

func TestBbsCredKillEmptyDisclosure(t *testing.T) {
	_, pres, _ := bcPres(t, []byte{}, nil, nil)
	if !BbsVerifyPresentation(pres, nil) || !BbsVerifyPresentation(pres, &BbsPresentOptions{Disclosed: []any{}}) {
		t.Fatal("a presentation that discloses nothing must verify")
	}
	for name, p := range map[string]map[string]any{
		"disclosed not a list": prWith(pres, "disclosed", "x"),
		"count junk":           prWith(pres, "messageCount", json.Number("abc")),
		"count missing":        prWith(pres, "messageCount", nil),
	} {
		if BbsVerifyPresentation(p, nil) {
			t.Fatalf("%s: verified", name)
		}
	}
	if BbsVerifyPresentation(pres, &BbsPresentOptions{Disclosed: []any{"x"}}) {
		t.Fatal("a malformed pinned disclosure must be refused")
	}
}
