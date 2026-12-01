package pca

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestAcpKillN7wParseEscapes(t *testing.T) {
	cases := []struct{ in, want string }{
		{`"\u0041B"`, "AB"},
		{`"\u0041"`, "A"},
		{`"\ud83d\ude00Z"`, "\U0001F600Z"},
		{`"\ud800\udc00"`, "\U00010000"},
		{`"\udbff\udfff"`, "\U0010FFFF"},
		{`"\ud800\udfff"`, "\U000103FF"},
		{`"\ud800\ue000"`, "\xed\xa0\x80\ue000"},
		{`"\ud800\udbff"`, "\xed\xa0\x80\xed\xaf\xbf"},
		{`"\udc00\udc00"`, "\xed\xb0\x80\xed\xb0\x80"},
		{`"\u0041\udc00"`, "A\xed\xb0\x80"},
		{`"\ud83d\u0041"`, "\xed\xa0\xbdA"},
		{`"\ud800\udc00\ud800\udc01"`, "\U00010000\U00010001"},
	}
	for _, c := range cases {
		v, err := acpParse(c.in)
		if err != nil || v != c.want {
			t.Fatalf("%s: (%q, %v) want %q", c.in, v, err, c.want)
		}
	}
	if _, err := acpParse(`"\ud83d\uzzzz"`); err == nil || err.Error() != "Bad Unicode escape in JSON" {
		t.Fatalf("a bad escape after a high surrogate: %v", err)
	}
}

func TestAcpKillN7wParseObjects(t *testing.T) {
	v, err := acpParse(`{"a" : 1 , "b" : 2 }`)
	if err != nil {
		t.Fatal(err)
	}
	if m := v.(map[string]any); len(m) != 2 || m["a"] != json.Number("1") || m["b"] != json.Number("2") {
		t.Fatalf("%v", m)
	}
	if _, err := acpParse(`{"a":1 }`); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		`{"\x":1}`: "Bad escaped character in JSON",
		`{"abc`:    "Unterminated string in JSON",
		"{\"a\x01\":1}": "Bad control character in string literal in JSON",
	} {
		if _, err := acpParse(in); err == nil || err.Error() != want {
			t.Fatalf("%q: %v want %q", in, err, want)
		}
	}
}

func TestAcpKillN7wExtractIntersectsCategories(t *testing.T) {
	a, err := AcpExtractPaymentAuthority([]any{AcpMerchantCategoryCaveat([]string{"a", "b"}), AcpMerchantCategoryCaveat([]string{"b", "c"})})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(a["categories"]); got != "[b]" {
		t.Fatalf("categories %s", got)
	}
}

func TestAcpKillN7wMintErrorsReturnNoToken(t *testing.T) {
	// null leaf
	p := acpKillProof()
	p["cap_chain"] = []any{nil}
	tok, err := AcpMintDelegatedPaymentToken(p, acpKillMintOpts())
	if err == nil || !strings.Contains(err.Error(), "reading 'caveats'") || tok != "" {
		t.Fatalf("null leaf: %q %v", tok, err)
	}
	// refusal
	o := acpKillMintOpts()
	o["amount"] = json.Number("5000")
	tok, err = AcpMintDelegatedPaymentToken(acpKillProof(), o)
	if err == nil || tok != "" {
		t.Fatalf("over cap: %q %v", tok, err)
	}
	// no session
	o = acpKillMintOpts()
	delete(o, "session")
	tok, err = AcpMintDelegatedPaymentToken(acpKillProof(), o)
	if err == nil || tok != "" {
		t.Fatalf("no session: %q %v", tok, err)
	}
	// a malformed caveat is refused, not skipped
	p = acpKillProof()
	p["cap_chain"] = []any{map[string]any{"holder": "alice", "caveats": []any{map[string]any{"type": AcpSpendCapType, "max": json.Number("-1")}}}}
	tok, err = AcpMintDelegatedPaymentToken(p, acpKillMintOpts())
	if _, isAuth := err.(*AcpAuthorityError); !isAuth || !strings.Contains(err.Error(), "malformed max_amount caveat") || tok != "" {
		t.Fatalf("malformed caveat: %q %v", tok, err)
	}
}
