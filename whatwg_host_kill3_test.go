package pca

import "testing"

func TestK10xWhatwgFileSlashShapes(t *testing.T) {
	for _, c := range []struct{ in, host, path string }{
		{"file:ab/c", "", "/ab/c"},
		{"file:a/", "", "/a/"},
		{"file:/a", "", "/a"},
		{"file:///x", "", "/x"},
	} {
		u, err := whatwgParse(c.in)
		if err != nil || u.host != c.host || u.pathname != c.path {
			t.Errorf("%q: host %q path %q err %v, want %q %q", c.in, u.host, u.pathname, err, c.host, c.path)
		}
	}
}

func TestK10xWhatwgOpaquePathTrailingSpace(t *testing.T) {
	u, err := whatwgParse("data:a ")
	if err != nil || u.pathname != "a " {
		t.Fatalf("got %q %v", u.pathname, err)
	}
}

func TestK10xWhatwgPathDotDotPops(t *testing.T) {
	for _, c := range []struct {
		p    string
		file bool
		want string
	}{
		{"../x", false, "/x"},
		{"ab/../x", true, "/x"},
		{"C:/d/../x", true, "/C:/x"},
		{"1:/../x", true, "/x"},
		{"CC:/../x", true, "/x"},
		{"C:/../x", true, "/C:/x"},
	} {
		if got := whatwgPath(c.p, true, c.file); got != c.want {
			t.Errorf("%q file=%v: %q, want %q", c.p, c.file, got, c.want)
		}
	}
}

func TestK10xWhatwgOpaqueHostBrackets(t *testing.T) {
	if got, err := whatwgOpaqueHost("[::1"); err == nil || got != "" {
		t.Errorf("unclosed bracket: %q %v", got, err)
	}
	if got, err := whatwgOpaqueHost("[::1]"); err != nil || got != "[::1]" {
		t.Errorf("closed bracket: %q %v", got, err)
	}
}

func TestK10xWhatwgHookHostRefusesEachForbidden(t *testing.T) {
	ok := func(s string) (string, error) { return s, nil }
	for _, d := range []string{"a#b", "a/b", "a%b", "a:b", "a?b", "a@b", "a[b", "a\\b", "a]b", "a^b", "a|b", "a<b", "a>b", "a\x7fb", "a\x01b", "a b"} {
		if got, err := whatwgHookHost(ok, d); err == nil || got != "" {
			t.Errorf("%q accepted: %q", d, got)
		}
	}
}

func TestK10xWhatwgIPv4PartOctal(t *testing.T) {
	if n, ok := whatwgIPv4Part("08"); ok {
		t.Errorf("08 is not octal: %d", n)
	}
	if n, ok := whatwgIPv4Part("010"); !ok || n != 8 {
		t.Errorf("010: %d %v", n, ok)
	}
	if n, ok := whatwgIPv4Part("0"); !ok || n != 0 {
		t.Errorf("0: %d %v", n, ok)
	}
}

func TestK10xWhatwgIPv4ErrorsReturnEmpty(t *testing.T) {
	for _, ls := range [][]string{{"1", "x"}, {"1", "2", "3", "256"}, {"1", "2", "3", "x"}} {
		if got, err := whatwgIPv4(ls); err == nil || got != "" {
			t.Errorf("%q: %q %v", ls, got, err)
		}
	}
}

func TestK10xWhatwgIPv4StrictLeadingZero(t *testing.T) {
	for _, s := range []string{"01.2.3.4", "1.2.3.00", "1..3.4"} {
		if _, err := whatwgIPv4Strict(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	if v, err := whatwgIPv4Strict("0.0.0.0"); err != nil || v != 0 {
		t.Errorf("zeros: %x %v", v, err)
	}
}

// the first delta is 735000, so the first-adapt divisor 700 vs 701 changes the bias that codes the second character.
func TestK10xPunycodeDampDivisor(t *testing.T) {
	if got, ok := punycodeEncode("\U000B3798\U000B3892"); !ok || got != "9831dkoa" {
		t.Fatalf("got %q %v", got, ok)
	}
}
