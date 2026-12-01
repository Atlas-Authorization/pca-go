package pca

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func n7wRe(t *testing.T, pat string) *regexp.Regexp {
	t.Helper()
	re, err := jsrCompile(pat)
	if err != nil {
		t.Fatalf("%s: %v", pat, err)
	}
	return re
}

func n7wMatch(t *testing.T, pat, s string) bool {
	t.Helper()
	return jsrTest(n7wRe(t, pat), s)
}

// n7wUnit is the Go string holding one UTF-16 code unit (a lone surrogate in its 3-byte form).
func n7wUnit(u int) string {
	if u >= 0xD800 && u <= 0xDFFF {
		return string([]byte{0xE0 | byte(u>>12), 0x80 | byte((u>>6)&0x3f), 0x80 | byte(u&0x3f)})
	}
	return string(rune(u))
}

func TestN7wJsreClassEscapesEveryUnit(t *testing.T) {
	isWS := func(u int) bool {
		switch {
		case u >= 9 && u <= 13, u == 32, u == 0xA0, u == 0x1680, u >= 0x2000 && u <= 0x200A, u == 0x2028, u == 0x2029, u == 0x202F, u == 0x205F, u == 0x3000, u == 0xFEFF:
			return true
		}
		return false
	}
	isDigit := func(u int) bool { return u >= '0' && u <= '9' }
	isWord := func(u int) bool { return isDigit(u) || u >= 'A' && u <= 'Z' || u >= 'a' && u <= 'z' || u == '_' }
	type cls struct {
		esc string
		in  func(int) bool
	}
	for _, c := range []cls{{"s", isWS}, {"w", isWord}, {"d", isDigit}} {
		pos := n7wRe(t, "^\\"+c.esc+"$")
		neg := n7wRe(t, "^\\"+strings.ToUpper(c.esc)+"$")
		units := []int{0xD800, 0xDBFF, 0xDC00, 0xDFFF}
		for u := 0; u <= 0xFFFF; u++ {
			if u < 0xD800 || u > 0xDFFF {
				units = append(units, u)
			}
		}
		for _, u := range units {
			s := n7wUnit(u)
			if jsrTest(pos, s) != c.in(u) || jsrTest(neg, s) == c.in(u) {
				t.Fatalf("unit %#x under %s: positive %v negative %v", u, c.esc, jsrTest(pos, s), jsrTest(neg, s))
			}
		}
	}
}

func TestN7wJsreNormMergesAdjacent(t *testing.T) {
	if got := fmt.Sprint(jsrNorm([]jsrIv{{1, 2}, {3, 4}})); got != "[{1 4}]" {
		t.Fatalf("adjacent: %s", got)
	}
	if got := fmt.Sprint(jsrNorm([]jsrIv{{3, 4}, {1, 2}, {6, 7}})); got != "[{1 4} {6 7}]" {
		t.Fatalf("unsorted: %s", got)
	}
}

func TestN7wJsreEmptyClassMatchesNothing(t *testing.T) {
	for _, pat := range []string{"^a[]b$", "^a[^\\s\\S]b$"} {
		for _, s := range []string{"ab", "a", "axb"} {
			if n7wMatch(t, pat, s) {
				t.Fatalf("%s matched %q", pat, s)
			}
		}
	}
}

func TestN7wJsreClassRangeAcrossSurrogates(t *testing.T) {
	pat := "^[\\u0041-\\ud900]$"
	if !n7wMatch(t, pat, "A") || !n7wMatch(t, pat, n7wUnit(0xD7FF)) || !n7wMatch(t, pat, n7wUnit(0xD900)) {
		t.Fatal("the range holds its ends and the units between")
	}
	for _, u := range []int{0xD901, 0xE000, 0xFFFF, 0x40} {
		if n7wMatch(t, pat, n7wUnit(u)) {
			t.Fatalf("unit %#x is outside the range", u)
		}
	}
}

func TestN7wJsreBracesAndGroups(t *testing.T) {
	if _, err := jsrCompile("a{6000000001}"); err == nil || !strings.Contains(err.Error(), "{6000000001,6000000001}") {
		t.Fatalf("the repeat count keeps growing below 2^30: %v", err)
	}
	if !n7wMatch(t, "^a{}$", "a{}") || n7wMatch(t, "^a{}$", "") || n7wMatch(t, "^a{}$", "a") {
		t.Fatal("an empty brace is literal text")
	}
	if !n7wMatch(t, "a{1", "a{1") || n7wMatch(t, "a{1", "a") {
		t.Fatal("an unterminated brace is literal text")
	}
	if !n7wMatch(t, "^(?:ab)+$", "abab") || n7wMatch(t, "^(?:ab)+$", "aba") || n7wMatch(t, "^(?:ab)+$", "ab:") {
		t.Fatal("a non-capturing group reads its whole body")
	}
}

func TestN7wJsreHexAtEndOfPattern(t *testing.T) {
	if !n7wMatch(t, "\\x41", "A") || n7wMatch(t, "\\x41", "x41") {
		t.Fatal("a hex escape that ends the pattern")
	}
	if !n7wMatch(t, "\\u0041", "A") || !n7wMatch(t, "^\\u0041$", "A") || n7wMatch(t, "^\\u0041$", "\x041") || n7wMatch(t, "^\\u0041$", "u0041") {
		t.Fatal("a unicode escape reads exactly four digits")
	}
}

func TestN7wJsreLegacyOctalIsThreeDigits(t *testing.T) {
	// a leading zero plus at most two more octal digits; any further digit is literal text
	cases := map[string]string{"^\\0123$": "\n3", "^\\0377$": "\x1f7", "^\\0777$": "?7", "^[\\0123]$": "3"}
	for pat, s := range cases {
		if !n7wMatch(t, pat, s) {
			t.Fatalf("%s must match %q", pat, s)
		}
	}
	if n7wMatch(t, "^\\0123$", "S") || !n7wMatch(t, "^[\\0123]$", "\n") || n7wMatch(t, "^[\\0123]$", "S") {
		t.Fatal("four octal digits are not one escape")
	}
}

func TestN7wJsreNegatedAndDashClasses(t *testing.T) {
	if !n7wMatch(t, "^[^a]$", "b") || n7wMatch(t, "^[^a]$", "a") || !n7wMatch(t, "^[^a]$", "^") {
		t.Fatal("a negated class")
	}
	for _, s := range []string{"a", "-"} {
		if !n7wMatch(t, "^[a-]$", s) {
			t.Fatalf("[a-] holds %q", s)
		}
	}
	if n7wMatch(t, "^[a-]$", "b") || n7wMatch(t, "^[a-]$", "]") {
		t.Fatal("[a-] is two literals")
	}
	if !n7wMatch(t, "^[a-a]$", "a") || n7wMatch(t, "^[a-a]$", "b") {
		t.Fatal("a one-character range")
	}
}
