package pca

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func l12bJS(t *testing.T, pat string) *regexp.Regexp {
	t.Helper()
	re, err := jsrCompile(pat)
	if err != nil {
		t.Fatalf("%s: %v", pat, err)
	}
	return re
}

func l12bJSMatch(t *testing.T, pat, s string) bool {
	t.Helper()
	return jsrTest(l12bJS(t, pat), s)
}

func l12bJSErr(t *testing.T, pat, want string) {
	t.Helper()
	if _, err := jsrCompile(pat); err == nil || err.Error() != want {
		t.Fatalf("%s: want %q, got %v", pat, want, err)
	}
}

func TestL12bJsreClassEscapeMembership(t *testing.T) {
	ws := []string{"\t", "\n", "\v", "\f", "\r", " ", " ", " ", " ", " ", " ", " ", " ", " ", "　", "\uFEFF"}
	notWS := []string{"\x08", "\x0e", "\x1f", "\u0085", "ᚁ", "῿", "​", "‮", "‰", "⁞", "、", "﻾", "a"}
	for _, s := range ws {
		if !l12bJSMatch(t, `^\s$`, s) || l12bJSMatch(t, `^\S$`, s) {
			t.Fatalf("%q is white space", s)
		}
	}
	for _, s := range notWS {
		if l12bJSMatch(t, `^\s$`, s) || !l12bJSMatch(t, `^\S$`, s) {
			t.Fatalf("%q is not white space", s)
		}
	}
	word := []string{"_", "a", "z", "A", "Z", "0", "9"}
	notWord := []string{"`", "{", "@", "[", "/", ":", "-", "^"}
	for _, s := range word {
		if !l12bJSMatch(t, `^\w$`, s) || l12bJSMatch(t, `^\W$`, s) {
			t.Fatalf("%q is a word character", s)
		}
	}
	for _, s := range notWord {
		if l12bJSMatch(t, `^\w$`, s) || !l12bJSMatch(t, `^\W$`, s) {
			t.Fatalf("%q is not a word character", s)
		}
	}
	if !l12bJSMatch(t, `^\d$`, "5") || l12bJSMatch(t, `^\D$`, "5") || l12bJSMatch(t, `^\d$`, "a") || !l12bJSMatch(t, `^\D$`, "a") {
		t.Fatal(`\d and \D`)
	}
}

func TestL12bJsreControlEscapes(t *testing.T) {
	for esc, v := range map[string]int{"f": 12, "n": 10, "r": 13, "t": 9, "v": 11} {
		for _, pat := range []string{`^\` + esc + `$`, `^[\` + esc + `]$`} {
			if !l12bJSMatch(t, pat, string(rune(v))) || l12bJSMatch(t, pat, string(rune(v-1))) || l12bJSMatch(t, pat, string(rune(v+1))) || l12bJSMatch(t, pat, esc) {
				t.Fatalf("%s denotes exactly U+%04X", pat, v)
			}
		}
	}
}

func TestL12bJsreIntervals(t *testing.T) {
	if got := fmt.Sprint(jsrNorm([]jsrIv{{1, 5}, {3, 8}})); got != "[{1 8}]" {
		t.Fatalf("overlap: %s", got)
	}
	if got := fmt.Sprint(jsrNorm([]jsrIv{{1, 8}, {2, 3}})); got != "[{1 8}]" {
		t.Fatalf("contained: %s", got)
	}
	if got := fmt.Sprint(jsrNeg([]jsrIv{{5, 6}})); got != "[{0 4} {7 65535}]" {
		t.Fatalf("negation: %s", got)
	}
	if got := fmt.Sprint(jsrNeg([]jsrIv{{0, 3}})); got != "[{4 65535}]" {
		t.Fatalf("negation from zero: %s", got)
	}
	if got := fmt.Sprint(jsrNeg([]jsrIv{{2, 3}, {6, 7}})); got != "[{0 1} {4 5} {8 65535}]" {
		t.Fatalf("two gaps: %s", got)
	}
	if got := fmt.Sprint(jsrNeg([]jsrIv{{0, 65535}})); got != "[]" {
		t.Fatalf("everything: %s", got)
	}
}

func TestL12bJsreRuneShift(t *testing.T) {
	for in, want := range map[int]int{0xD7FF: 0xD7FF, 0xD800: 0x1D800, 0xDBFF: 0x1DBFF, 0xDFFF: 0x1DFFF, 0xE000: 0xE000, 0x41: 0x41} {
		if got := jsrRune(in); got != want {
			t.Fatalf("jsrRune(%x) = %x, want %x", in, got, want)
		}
	}
}

func TestL12bJsreBraces(t *testing.T) {
	for n, want := range map[int]bool{11: false, 12: true, 13: false} {
		if got := l12bJSMatch(t, `^a{12}$`, strings.Repeat("a", n)); got != want {
			t.Fatalf("a{12} on %d: %v", n, got)
		}
	}
	if !l12bJSMatch(t, `^a{2,}$`, "aaaaa") || l12bJSMatch(t, `^a{2,}$`, "a") {
		t.Fatal("a{2,} is open ended")
	}
	if !l12bJSMatch(t, `^a{2,3}$`, "aaa") || l12bJSMatch(t, `^a{2,3}$`, "aaaa") {
		t.Fatal("a{2,3}")
	}
	l12bJSErr(t, `a{3,2}`, "Invalid regular expression: numbers out of order in {} quantifier")
	if _, err := jsrCompile(`a{20000000000}`); err == nil || !strings.Contains(err.Error(), "{2000000000,2000000000}") {
		t.Fatalf("the repeat count stops growing past 2^30: %v", err)
	}
	// a brace that is not a quantifier is literal text
	if !l12bJSMatch(t, `ax5}`, "ax5}") || l12bJSMatch(t, `^ax5}$`, "axxxxx") {
		t.Fatal("a stray brace stays literal")
	}
}

func TestL12bJsreWordBoundaries(t *testing.T) {
	if !l12bJSMatch(t, `\bfoo\b`, "a foo b") || l12bJSMatch(t, `\bfoo\b`, "afoob") {
		t.Fatal(`\b`)
	}
	if !l12bJSMatch(t, `a\Bb`, "ab") || l12bJSMatch(t, `a\Bb`, "a b") {
		t.Fatal(`\B`)
	}
}

func TestL12bJsreNestingLimit(t *testing.T) {
	ok := strings.Repeat("(", 200) + "a" + strings.Repeat(")", 200)
	if !l12bJSMatch(t, ok, "a") {
		t.Fatal("200 nested groups are allowed")
	}
	deep := strings.Repeat("(", 201) + "a" + strings.Repeat(")", 201)
	l12bJSErr(t, deep, "Invalid regular expression: too deeply nested")
}

func TestL12bJsreHexEscapes(t *testing.T) {
	cases := map[string]string{
		`^\x41$`: "A", `^\x39$`: "9", `^\x30$`: "0", `^\x0a$`: "\n", `^\x0A$`: "\n", `^\x0b$`: "\x0b", `^\x0B$`: "\x0b",
		`^\x0f$`: "\x0f", `^\x0F$`: "\x0f", `^\x6f$`: "o", `^\x4F$`: "O", `^\x4a$`: "J", `^\x4A$`: "J", `^\xZZ$`: "xZZ",
		`^A$`: "A", `^J$`: "J", `^\uZZZZ$`: "uZZZZ", `^\u004$`: "u004", `\x4`: "x4", `^\xg1$`: "xg1", `^\x4g$`: "x4g",
	}
	for pat, s := range cases {
		if !l12bJSMatch(t, pat, s) {
			t.Fatalf("%s must match %q", pat, s)
		}
	}
	if l12bJSMatch(t, `^\x4g$`, "\x04g") || l12bJSMatch(t, `^\x41$`, "\x041") {
		t.Fatal("a hex escape reads exactly two digits")
	}
}

func TestL12bJsreOctalEscapes(t *testing.T) {
	cases := map[string]string{
		`^\0$`: "\x00", `^\012$`: "\n", `^\07$`: "\x07", `^\077$`: "?", `^\00$`: "\x00", `^\09$`: "\x009", `^\0a$`: "\x00a", `^\08$`: "\x008",
	}
	for pat, s := range cases {
		if !l12bJSMatch(t, pat, s) {
			t.Fatalf("%s must match %q", pat, s)
		}
	}
	if l12bJSMatch(t, `^\00$`, "\x000") || l12bJSMatch(t, `^\07$`, "\x007") {
		t.Fatal("a following octal digit belongs to the escape")
	}
}

func TestL12bJsreControlLetterEscapes(t *testing.T) {
	cases := map[string]string{
		`^\cJ$`: "\n", `^\cj$`: "\n", `^\cA$`: "\x01", `^\ca$`: "\x01", `^\cZ$`: "\x1a", `^\cz$`: "\x1a", `^\cJx$`: "\nx",
		`^\c1$`: `\c1`, `^\c_$`: `\c_`, `^\c!$`: `\c!`,
		`^[\c1]$`: "\x11", `^[\c0]$`: "\x10", `^[\c9]$`: "\x19", `^[\c_]$`: "\x1f", `^[\c!]$`: `\`, `^[\cJ]$`: "\n",
	}
	for pat, s := range cases {
		if !l12bJSMatch(t, pat, s) {
			t.Fatalf("%s must match %q", pat, s)
		}
	}
	if l12bJSMatch(t, `^[\c!]$`, "\x01") || l12bJSMatch(t, `^\c!$`, "\x01") || l12bJSMatch(t, `^\c1$`, "\x11") {
		t.Fatal("only a letter (or, in a class, a digit or underscore) makes a control escape")
	}
}

func TestL12bJsreEscapeAtEndOfPattern(t *testing.T) {
	l12bJSErr(t, `a\`, `Invalid regular expression: \ at end of pattern`)
}

func TestL12bJsreCharacterClasses(t *testing.T) {
	if !l12bJSMatch(t, `^[\q]$`, "q") || l12bJSMatch(t, `^[\q]$`, "\x08") {
		t.Fatal(`only \b means backspace in a class`)
	}
	if !l12bJSMatch(t, `^[\b]$`, "\x08") {
		t.Fatal(`\b in a class is backspace`)
	}
	if !l12bJSMatch(t, `^[\dx]$`, "x") || !l12bJSMatch(t, `^[\dx]$`, "5") || l12bJSMatch(t, `^[\dx]$`, "y") {
		t.Fatal(`[\dx]`)
	}
	for _, s := range []string{"5", "-", "x"} {
		if !l12bJSMatch(t, `^[\d-x]$`, s) || !l12bJSMatch(t, `^[x-\d]$`, s) {
			t.Fatalf("a class escape beside a dash makes the dash literal: %q", s)
		}
	}
	if l12bJSMatch(t, `^[\d-x]$`, "y") || l12bJSMatch(t, `^[\d-x]$`, "w") {
		t.Fatal(`[\d-x] is not a range`)
	}
	if !l12bJSMatch(t, `^[\d]$`, "5") || l12bJSMatch(t, `^[\d]$`, "a") {
		t.Fatal(`[\d]`)
	}
	l12bJSErr(t, `[b-a]`, "Invalid regular expression: range out of order in character class")
}
