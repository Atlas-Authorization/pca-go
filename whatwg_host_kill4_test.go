package pca

import "testing"

func TestP8xWhatwgParseTrimsOnlyControlsAndSpace(t *testing.T) {
	if u, err := whatwgParse(" \x01 http://a.example/x\x20"); err != nil || u.host != "a.example" || u.pathname != "/x" {
		t.Fatalf("control and space trimmed: %+v %v", u, err)
	}
	if u, err := whatwgParse("!http://a.example/"); err == nil {
		t.Fatalf("0x21 is not trimmed: %+v", u)
	}
}

func TestP8xWhatwgSchemeCharacters(t *testing.T) {
	u, err := whatwgParse("a059:b")
	if err != nil || u.scheme != "a059" || u.pathname != "b" {
		t.Fatalf("digits in a scheme: %+v %v", u, err)
	}
}

func TestP8xWhatwgOpaquePathSpaceBeforeQueryAtTheEnd(t *testing.T) {
	for in, want := range map[string]string{"data:a ?": "a%20", "data:a #": "a%20", "data:a\x7f": "a%7F", "data:a~": "a~"} {
		if u, err := whatwgParse(in); err != nil || u.pathname != want {
			t.Errorf("%q: %q %v, want %q", in, u.pathname, err, want)
		}
	}
}

func TestP8xWhatwgFileKeepsDriveLetterOnly(t *testing.T) {
	if u, err := whatwgParse("file:///C:/../x"); err != nil || u.pathname != "/C:/x" {
		t.Fatalf("file: %+v %v", u, err)
	}
	if u, err := whatwgParse("https://h.example/C:/../x"); err != nil || u.pathname != "/x" {
		t.Fatalf("https: %+v %v", u, err)
	}
}

func TestP8xWhatwgAuthorityPortSecondColon(t *testing.T) {
	if got, err := whatwgAuthority("h:1:2", "", true); err == nil || got != "" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestP8xWhatwgOpaqueHostRefusalsAndEscapes(t *testing.T) {
	if got, err := whatwgOpaqueHost("a b"); err == nil || got != "" {
		t.Errorf("forbidden code point: %q %v", got, err)
	}
	if got, err := whatwgOpaqueHost("~"); err != nil || got != "~" {
		t.Errorf("tilde: %q %v", got, err)
	}
	if got, err := whatwgOpaqueHost("a\x02b"); err != nil || got != "a%02b" {
		t.Errorf("control: %q %v", got, err)
	}
}

func TestP8xWhatwgDomainHostRefusalsReturnEmpty(t *testing.T) {
	for _, in := range []string{"[::1", "%ff", "a b", "a\x7fb"} {
		if got, err := whatwgDomainHost(in); err == nil || got != "" {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

func TestP8xWhatwgIPv4PartRanges(t *testing.T) {
	if n, ok := whatwgIPv4Part("9223372036854775808"); !ok || n != 1<<63 {
		t.Errorf("2^63: %d %v", n, ok)
	}
	if n, ok := whatwgIPv4Part("99999999999999999999"); !ok || n != 1<<40 {
		t.Errorf("out of range: %d %v", n, ok)
	}
	if n, ok := whatwgIPv4Part("x"); ok || n != 0 {
		t.Errorf("not a number: %d %v", n, ok)
	}
}

func TestP8xWhatwgIPv4RefusesFiveLabelsEvenWithAZeroLast(t *testing.T) {
	if got, err := whatwgIPv4([]string{"1", "2", "3", "4", "0"}); err == nil || got != "" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestP8xWhatwgIPv4StrictErrorsReturnZero(t *testing.T) {
	for _, s := range []string{"1.2.3", "01.2.3.4", "256.1.1.1", "a.1.1.1"} {
		if v, err := whatwgIPv4Strict(s); err == nil || v != 0 {
			t.Errorf("%q: %x %v", s, v, err)
		}
	}
}

func TestP8xWhatwgIPv6Refusals(t *testing.T) {
	for _, in := range []string{"::1.2.3", "1:2:3", "1:2:3:4::5:6:7:8", "g::"} {
		if got, err := whatwgIPv6(in); err == nil || got != "" {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

func TestP8xPunycodeNonBasicLowControlIsEncoded(t *testing.T) {
	got, ok := punycodeEncode("\u0080")
	if !ok || got == "" {
		t.Fatalf("%q %v", got, ok)
	}
	for i := 0; i < len(got); i++ {
		if got[i] >= 0x80 {
			t.Fatalf("U+0080 must be encoded, not copied: %q", got)
		}
	}
}
