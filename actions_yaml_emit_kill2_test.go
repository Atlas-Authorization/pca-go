package pca

import (
	"strings"
	"testing"
)

func l16Rep(s string, n int) string { return strings.Repeat(s, n) }

func l16Fold(text, indent, mode string, ias yOpt) (string, int) {
	n := 0
	got := yFold(text, indent, mode, ias, func() { n++ })
	return got, n
}

func TestL16FromUnitsPairAfterPlain(t *testing.T) {
	if got := yFromUnits("a" + yToUnits("\U0001F600")); got != "a\U0001F600" {
		t.Errorf("a pair after a plain unit recombines: %q", got)
	}
}

func TestL16FoldIndentAtStartForcesFirstFold(t *testing.T) {
	got, n := l16Fold(l16Rep("a", 90), "", "flow", yOpt{61, true})
	if want := "\n" + l16Rep("a", 90); got != want || n != 1 {
		t.Errorf("a deep start column folds at 0: %q overflow=%d", got, n)
	}
	got, n = l16Fold("a "+l16Rep("b", 100), "", "flow", yOpt{61, true})
	if want := "\na\n" + l16Rep("b", 100); got != want || n != 1 {
		t.Errorf("fold at 0 then at 1: %q overflow=%d", got, n)
	}
}

func TestL16FoldBlockLeadingSpaceAndNewline(t *testing.T) {
	plain := l16Rep("a", 40) + " " + l16Rep("b", 40) + " " + l16Rep("c", 40)
	got, n := l16Fold(plain, "", "block", yOpt{})
	if want := l16Rep("a", 40) + "\n" + l16Rep("b", 40) + "\n" + l16Rep("c", 40); got != want || n != 0 {
		t.Errorf("block without more-indented lines keeps the 80 column end: %q", got)
	}
	nl := " " + l16Rep("a", 50) + "\n" + l16Rep("b", 5) + " " + l16Rep("c", 30)
	if got, n = l16Fold(nl, "", "block", yOpt{}); got != nl || n != 0 {
		t.Errorf("block: a more-indented first line moves the end past its line: %q overflow=%d", got, n)
	}
	lead := " aaaaa " + l16Rep("b", 100)
	if got, n = l16Fold(lead, "", "block", yOpt{}); got != lead || n != 0 {
		t.Errorf("block: a leading more-indented line never folds: %q overflow=%d", got, n)
	}
	if got, n = l16Fold(lead, "", "flow", yOpt{}); got != " aaaaa\n"+l16Rep("b", 100) || n != 1 {
		t.Errorf("flow folds a leading space text: %q overflow=%d", got, n)
	}
}

func TestL16FoldFlowNewlineDoesNotConsume(t *testing.T) {
	text := l16Rep("a", 10) + "\n " + l16Rep("b", 50) + " " + l16Rep("c", 30)
	want := l16Rep("a", 10) + "\n " + l16Rep("b", 50) + "\n" + l16Rep("c", 30)
	if got, _ := l16Fold(text, "", "flow", yOpt{}); got != want {
		t.Errorf("%q", got)
	}
}

func TestL16FoldNulCharacter(t *testing.T) {
	text := l16Rep("a", 70) + "\x00" + l16Rep("a", 10) + " " + l16Rep("b", 30)
	want := l16Rep("a", 70) + "\x00" + l16Rep("a", 10) + "\n" + l16Rep("b", 30)
	if got, _ := l16Fold(text, "", "flow", yOpt{}); got != want {
		t.Errorf("a NUL is a character, not the end: %q", got)
	}
	text = l16Rep("a", 60) + " \x00" + l16Rep("c", 50)
	want = l16Rep("a", 60) + "\n\x00" + l16Rep("c", 50)
	if got, _ := l16Fold(text, "", "flow", yOpt{}); got != want {
		t.Errorf("a space before a NUL is a split point: %q", got)
	}
}

func TestL16FoldQuotedEscapes(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"x", l16Rep("a", 60) + "\\xA  " + l16Rep("c", 40), l16Rep("a", 60) + "\\xA \n" + l16Rep("c", 40)},
		{"u", l16Rep("a", 60) + "\\u123  " + l16Rep("c", 40), l16Rep("a", 60) + "\\u123 \n" + l16Rep("c", 40)},
		{"U", l16Rep("a", 40) + "\\U1234567  " + l16Rep("c", 60), l16Rep("a", 40) + "\\U1234567 \n" + l16Rep("c", 60)},
		{"before an escape", l16Rep("a", 76) + "\\x41" + l16Rep("a", 30), l16Rep("a", 76) + "\\\n\\x41" + l16Rep("a", 30)},
	}
	for _, c := range cases {
		if got, _ := l16Fold(c.text, "", "quoted", yOpt{}); got != c.want {
			t.Errorf("%s: %q want %q", c.name, got, c.want)
		}
	}
}

func TestL16DocMarker(t *testing.T) {
	cases := map[string]bool{"%a": true, "---": true, "...": true, "x\n---": true, "x\r...": true, "----": true, "x---": false, "--": false, "x\n--": false, "a%": false, "": false, "ab": false}
	for s, want := range cases {
		if got := yContainsDocMarker(s); got != want {
			t.Errorf("yContainsDocMarker(%q)=%v want %v", s, got, want)
		}
	}
	// 64 runes: a heap rune slice with no spare capacity, so an unclamped window would run off the end
	if yContainsDocMarker(l16Rep("a", 62) + "\na") {
		t.Errorf("no marker in a 64 rune text")
	}
}

func TestL16LineLenOver(t *testing.T) {
	if yLineLenOver("abc", 0, 0) {
		t.Errorf("a zero width has no over-long line")
	}
	if !yLineLenOver("abc", 1, 0) {
		t.Errorf("a 3 unit line is over width 1")
	}
	if !yLineLenOver("ab\ncdefgh", 5, 0) {
		t.Errorf("the second line (6 units) is over width 5")
	}
}

func TestL16DoubleQuotedEscapes(t *testing.T) {
	cases := map[string]string{"\x0b": `"\v"`, "\x1b": `"\e"`, "\x01": `"\x01"`, "\x1f": `"\x1f"`}
	for in, want := range cases {
		if got := yDoubleQuoted(in, &yctx{}); got != want {
			t.Errorf("yDoubleQuoted(%q)=%s want %s", in, got, want)
		}
	}
}

func TestL16DoubleQuotedDocMarkerIndent(t *testing.T) {
	got := yDoubleQuoted("---\n"+l16Rep("a", 40), &yctx{})
	if want := "\"---\n\n  " + l16Rep("a", 40) + "\""; got != want {
		t.Errorf("%q", got)
	}
}

func TestL16DoubleQuotedBackslashPair(t *testing.T) {
	got := yDoubleQuoted("\\n"+l16Rep("a", 40), &yctx{})
	if want := "\"\\\\n" + l16Rep("a", 40) + "\""; got != want {
		t.Errorf("an escaped backslash is skipped as a pair: %q", got)
	}
}

func TestL16FoldMoreIndented(t *testing.T) {
	cases := map[string]string{" a\n\nb": " a\nb", "a\n b\nc": "a bc", "a\n": "a\n"}
	for in, want := range cases {
		if got := yFoldMoreIndented(in); got != want {
			t.Errorf("yFoldMoreIndented(%q)=%q want %q", in, got, want)
		}
	}
}

func TestL16BlockStringForcedIndent(t *testing.T) {
	if got := yBlockString("a\nb\n", &yctx{forceBlockIndent: true}); got != "|\n  a\n  b" {
		t.Errorf("%q", got)
	}
}

func TestL16NilSequenceRefused(t *testing.T) {
	_, err := YamlStringify((*[]any)(nil))
	if err == nil || !strings.Contains(err.Error(), "cannot write a nil sequence as YAML") {
		t.Errorf("a nil sequence pointer is an error: %v", err)
	}
}

func TestL16UnresolvedAlias(t *testing.T) {
	_, err := yRun(func(b *yBuilder) any { return &yAlias{"zz"} })
	if err == nil || !strings.Contains(err.Error(), "Unresolved alias") {
		t.Errorf("an alias without its anchor is an error: %v", err)
	}
}

func TestL16AnchoredValueStaysOnKeyLine(t *testing.T) {
	p := &[]any{"x"}
	m := map[string]any{"a": p, "b": p}
	recordKeyOrder(m, []string{"a", "b"})
	got, err := YamlStringify(m)
	if err != nil || got != "a: &a1\n  - x\nb: *a1\n" {
		t.Errorf("%q %v", got, err)
	}
}

func TestL16AnchorShiftsFirstColumn(t *testing.T) {
	long := l16Rep("a", 40) + " " + l16Rep("b", 36) + " " + l16Rep("c", 30)
	p := &[]any{long}
	got, err := YamlStringify([]any{p, p})
	want := l16Rep("a", 40) + "\n    " + l16Rep("b", 36) + " " + l16Rep("c", 30)
	if err != nil || !strings.Contains(got, want) {
		t.Errorf("the anchor and its space take 4 columns of the first line: %q %v", got, err)
	}
}
