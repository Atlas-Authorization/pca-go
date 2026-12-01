package pca

import (
	"errors"
	"testing"
)

func TestL7wParseHostAndPath(t *testing.T) {
	for _, c := range []struct{ in, host, path string }{
		{"file://", "", "/"},
		{"file:/", "", "/"},
		{"file://C:/x", "", "/C:/x"},
		{"file://example.com/x", "example.com", "/x"},
		{"file://localhost/x", "", "/x"},
		{"data:a ?x", "", "a%20"},
		{"data:~\u00e9", "", "~%C3%A9"},
		{"https://example.com:8080/", "example.com:8080", "/"},
		{"https://a!b/", "a!b", "/"},
		{"https://\u00e9a/", "xn--a-9fa", "/"},
	} {
		u, err := whatwgParse(c.in)
		if err != nil || u.host != c.host || u.pathname != c.path {
			t.Errorf("%q: host %q path %q err %v, want %q %q", c.in, u.host, u.pathname, err, c.host, c.path)
		}
	}
}

func TestL7wParseRefusals(t *testing.T) {
	for _, in := range []string{"file://a b/x", "https://%ff/"} {
		if u, err := whatwgParse(in); err == nil {
			t.Errorf("%q parsed: %+v", in, u)
		}
	}
}

func TestL7wDriveLetter(t *testing.T) {
	for s, want := range map[string]bool{"C:": true, "c|": true, "C": false, "ab": false, "C:x": false, "": false, "1:": false} {
		if got := whatwgDriveLetter(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

func TestL7wPath(t *testing.T) {
	for _, c := range []struct {
		p             string
		special, file bool
		want          string
	}{
		{"", false, false, ""},
		{"", true, false, "/"},
		{"a", false, false, "/a"},
		{"a/../b", false, false, "/b"},
		{"C:/../x", true, true, "/C:/x"},
		{"C:/../x", true, false, "/x"},
	} {
		if got := whatwgPath(c.p, c.special, c.file); got != c.want {
			t.Errorf("%q: %q, want %q", c.p, got, c.want)
		}
	}
}

func TestL7wASCIIAlphaEdges(t *testing.T) {
	for c, want := range map[byte]bool{'a': true, 'z': true, 'A': true, 'Z': true, '@': false, '[': false, '`': false, '{': false} {
		if isASCIIAlpha(c) != want {
			t.Errorf("%q", c)
		}
	}
}

func TestL7wOpaqueHostEncodesNonAscii(t *testing.T) {
	if got, err := whatwgOpaqueHost("\u00e9"); err != nil || got != "%C3%A9" {
		t.Fatalf("got %q %v", got, err)
	}
	if got, err := whatwgOpaqueHost("a\x7f"); err != nil || got != "a%7F" {
		t.Fatalf("del: %q %v", got, err)
	}
}

func TestL7wHookHost(t *testing.T) {
	ok := func(s string) (string, error) { return s, nil }
	if got, err := whatwgHookHost(ok, "a b"); err == nil || got != "" {
		t.Errorf("forbidden code point: %q %v", got, err)
	}
	if got, err := whatwgHookHost(func(string) (string, error) { return "", nil }, "x"); err == nil || got != "" {
		t.Errorf("empty result: %q %v", got, err)
	}
	if got, err := whatwgHookHost(func(string) (string, error) { return "x", errors.New("no") }, "x"); err == nil || got != "" {
		t.Errorf("hook error: %q %v", got, err)
	}
	if got, err := whatwgHookHost(ok, "example.com"); err != nil || got != "example.com" {
		t.Errorf("control: %q %v", got, err)
	}
}

func TestL7wPercentDecodeBytes(t *testing.T) {
	if got, _ := percentDecodeBytes("a%41%zz%4"); got != "aA%zz%4" {
		t.Errorf("got %q", got)
	}
}

func TestL7wIPv4(t *testing.T) {
	if n, ok := whatwgIPv4Part("0x"); n != 0 || !ok {
		t.Errorf("0x: %d %v", n, ok)
	}
	if got, err := whatwgIPv4([]string{"1", "2", "3", "4", "5"}); err == nil || got != "" {
		t.Errorf("five parts: %q %v", got, err)
	}
	if _, err := whatwgIPv4Strict("1.2.3"); err == nil {
		t.Error("three parts passed the strict reader")
	}
	if v, err := whatwgIPv4Strict("1.2.3.4"); err != nil || v != 0x01020304 {
		t.Errorf("control: %x %v", v, err)
	}
}

func TestL7wIPv6(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"1:2:3:4:5:6:7::", "[1:2:3:4:5:6:7:0]"},
		{"1:0:0:2:3:4:5:6", "[1::2:3:4:5:6]"},
		{"1:0:0:2:0:0:3:4", "[1::2:0:0:3:4]"},
		{"1:0:2:3:4:5:6:7", "[1:0:2:3:4:5:6:7]"},
		{"1::", "[1::]"},
	} {
		if got, err := whatwgIPv6(c.in); err != nil || got != c.want {
			t.Errorf("%q: %q %v, want %q", c.in, got, err, c.want)
		}
	}
	if got, err := whatwgIPv6("00001::"); err == nil {
		t.Errorf("five hex digits accepted: %q", got)
	}
}

// RFC 3492 section 7.1 sample strings.
func TestL7wPunycodeSamples(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"\u0644\u064A\u0647\u0645\u0627\u0628\u062A\u0643\u0644\u0645\u0648\u0634\u0639\u0631\u0628\u064A\u061F", "egbpdaj6bu4bxfgehfvwxn"},
		{"\u4ED6\u4EEC\u4E3A\u4EC0\u4E48\u4E0D\u8BF4\u4E2D\u6587", "ihqwcrb4cv8a8dqg056pqjye"},
		{"Pro\u010Dprost\u011Bnemluv\u00ED\u010Desky", "Proprostnemluvesky-uyb24dma41a"},
		{"\u306A\u305C\u307F\u3093\u306A\u65E5\u672C\u8A9E\u3092\u8A71\u3057\u3066\u304F\u308C\u306A\u3044\u306E\u304B", "n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa"},
		{"b\u00fccher", "bcher-kva"},
	} {
		if got, ok := punycodeEncode(c.in); !ok || got != c.want {
			t.Errorf("%q: %q %v, want %q", c.in, got, ok, c.want)
		}
	}
}
