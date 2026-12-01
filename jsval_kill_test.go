package pca

import "testing"

func TestUtf16StringSurrogateBounds(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []uint16
		want string
	}{
		"pair":                 {[]uint16{0xD83D, 0xDE00}, "\U0001F600"},
		"low then low":         {[]uint16{0xDC00, 0xDC00}, "\xed\xb0\x80\xed\xb0\x80"},
		"high then 0xE000":     {[]uint16{0xD800, 0xE000}, "\xed\xa0\x80\ue000"},
		"high then last low":   {[]uint16{0xD800, 0xDFFF}, "\U000103FF"},
		"lone high at the end": {[]uint16{0xD800}, "\xed\xa0\x80"},
	} {
		if got := utf16String(tc.in); got != tc.want {
			t.Errorf("%s: got %q want %q", name, got, tc.want)
		}
	}
}

func TestWtfToUTF8Surrogates(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"plain":            {"abc", "abc"},
		"first surrogate":  {"\xed\xa0\x80", "�"},
		"last surrogate":   {"\xed\xbf\xbf", "�"},
		"in the middle":    {"a\xed\xa0\x80b", "a�b"},
		"just below range": {"\xed\x9f\xbf", "\xed\x9f\xbf"},
		"just above range": {"\xed\xc0\x80", "\xed\xc0\x80"},
		"truncated escape": {"\xed\xa0", "\xed\xa0"},
		// continuation-looking bytes after something that is not 0xED are left alone
		"not a lead byte": {"a\xa0\xa0\xa0\xed\x41", "a\xa0\xa0\xa0\xed\x41"},
	} {
		if got := wtfToUTF8(tc.in); got != tc.want {
			t.Errorf("%s: got %q want %q", name, got, tc.want)
		}
	}
}
