package pca

import "testing"

func TestN1uWhatwgFileHostWithoutPath(t *testing.T) {
	u, err := whatwgParse("file://example.com")
	if err != nil || u.host != "example.com" || u.pathname != "/" {
		t.Fatalf("got %+v %v", u, err)
	}
}

func TestN1uWhatwgAuthorityBadPortReturnsEmpty(t *testing.T) {
	if got, err := whatwgAuthority("h:x", "", true); err == nil || got != "" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestN1uWhatwgEndsInNumber(t *testing.T) {
	for _, c := range []struct {
		labels []string
		want   bool
	}{
		{[]string{""}, false},
		{[]string{"1", ""}, true},
		{[]string{"a", ""}, false},
		{[]string{"a", "", ""}, false},
		{[]string{"a", "09"}, true},
		{[]string{"a", "089"}, true},
		{[]string{"a", "0x1f"}, true},
		{[]string{"a", "b"}, false},
	} {
		if got := whatwgEndsInNumber(c.labels); got != c.want {
			t.Errorf("%q: %v, want %v", c.labels, got, c.want)
		}
	}
}

func TestN1uWhatwgIPv4Serialization(t *testing.T) {
	for _, c := range []struct {
		labels []string
		want   string
	}{
		{[]string{"255", "255", "255", "255"}, "255.255.255.255"},
		{[]string{"192", "168", "1", "1"}, "192.168.1.1"},
		{[]string{"10", "9", "99", "199"}, "10.9.99.199"},
	} {
		if got, err := whatwgIPv4(c.labels); err != nil || got != c.want {
			t.Errorf("%q: %q %v, want %q", c.labels, got, err, c.want)
		}
	}
	if h, err := whatwgHost("http://0xffffffff/"); err != nil || h != "255.255.255.255" {
		t.Errorf("hex form: %q %v", h, err)
	}
}

func TestN1uWhatwgIPv6ErrorsReturnEmpty(t *testing.T) {
	for _, in := range []string{"1::2::3", "zz::1", "1::zz"} {
		if got, err := whatwgIPv6(in); err == nil || got != "" {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

// delta lands exactly on the adapt threshold (455) before a later digit is coded.
func TestN1uPunycodeAdaptThreshold(t *testing.T) {
	if got, ok := punycodeEncode("aaa凜閭"); !ok || got != "aaa-d91sth" {
		t.Fatalf("got %q %v", got, ok)
	}
}
