package pca

import (
	"strings"
	"testing"
)

func TestK13xAcpUTF8(t *testing.T) {
	cases := []struct{ in, want string }{
		{"abc", "abc"},
		{"\xff", "�"},
		{"a\xffb", "a�b"},
		{"\xe2\x82", "��"},
		{"\xc3\xa9", "é"},
		{"\xef\xbf\xbd", "�"},
	}
	for _, c := range cases {
		if got := acpUTF8([]byte(c.in)); got != c.want {
			t.Fatalf("acpUTF8(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestK13xAcpParseLoneLowSurrogateBoundary(t *testing.T) {
	v, err := acpParse(`"\udfff"`)
	if err != nil || v != "\xed\xbf\xbf" {
		t.Fatalf("(%q, %v)", v, err)
	}
	v, err = acpParse(`"\ud800"`)
	if err != nil || v != "\xed\xa0\x80" {
		t.Fatalf("lone high surrogate: (%q, %v)", v, err)
	}
}

func TestK13xAcpMintNullProofReadsCapChain(t *testing.T) {
	tok, err := AcpMintDelegatedPaymentToken(nil, acpKillMintOpts())
	if err == nil || !strings.Contains(err.Error(), "reading 'cap_chain'") || tok != "" {
		t.Fatalf("%q %v", tok, err)
	}
}
