package pca

import (
	"math"
	"strings"
	"testing"
)

// Runes are written as literals so a shifted surrogate base shows.
func TestP7xYamlUnitRuneMapping(t *testing.T) {
	cases := []struct {
		u    uint16
		want rune
	}{{0x41, 0x41}, {0xD7FF, 0xD7FF}, {0xD800, 0x10000}, {0xD841, 0x10041}, {0xDFFF, 0x107FF}, {0xE000, 0xE000}}
	for _, c := range cases {
		if got := yUnitRune(c.u); got != c.want {
			t.Errorf("yUnitRune(%#x)=%#x want %#x", c.u, got, c.want)
		}
	}
}

func TestP7xYamlRuneUnitMapping(t *testing.T) {
	cases := []struct {
		r    rune
		want uint16
	}{{0x61, 0x61}, {0xFFFF, 0xFFFF}, {0x10000, 0xD800}, {0x10041, 0xD841}, {0x107FF, 0xDFFF}}
	for _, c := range cases {
		if got := yRuneUnit(c.r); got != c.want {
			t.Errorf("yRuneUnit(%#x)=%#x want %#x", c.r, got, c.want)
		}
	}
}

func TestP7xYamlSurrogateRanges(t *testing.T) {
	hi := map[rune]bool{0xFFFF: false, 0x10000: true, 0x103FF: true, 0x10400: false, 0x107FF: false}
	for r, want := range hi {
		if yIsHi(r) != want {
			t.Errorf("yIsHi(%#x) must be %v", r, want)
		}
	}
	lo := map[rune]bool{0x103FF: false, 0x10400: true, 0x107FF: true, 0x10800: false}
	for r, want := range lo {
		if yIsLo(r) != want {
			t.Errorf("yIsLo(%#x) must be %v", r, want)
		}
	}
}

func TestP7xYamlFromUnitsLoneHalfBytes(t *testing.T) {
	if got := yFromUnits(string(rune(0x10041))); got != "\xed\xa1\x81" {
		t.Errorf("a lone high half is its 3 byte form: %q", got)
	}
	if got := yFromUnits(string(rune(0x1047F))); got != "\xed\xb1\xbf" {
		t.Errorf("a lone low half is its 3 byte form: %q", got)
	}
}

func TestP7xYamlSliceStartPastEnd(t *testing.T) {
	if got := string(ySlice([]rune("abcde"), 3, 1)); got != "" {
		t.Errorf("a start after the end is empty: %q", got)
	}
}

func TestP7xYamlFoldMinContentAndOverflow(t *testing.T) {
	indent := strings.Repeat(" ", 70)
	text := l16Rep("a", 10) + " " + l16Rep("b", 11)
	got, n := l16Fold(text, indent, "flow", yOpt{})
	if want := l16Rep("a", 10) + "\n" + indent + l16Rep("b", 11); got != want || n != 0 {
		t.Errorf("a 22 unit text folds once, with no overflow: %q overflow=%d", got, n)
	}
}

func TestP7xYamlFoldSplitAfterNul(t *testing.T) {
	text := l16Rep("a", 60) + "\x00 " + l16Rep("c", 50)
	want := l16Rep("a", 60) + "\x00\n" + l16Rep("c", 50)
	if got, _ := l16Fold(text, "", "flow", yOpt{}); got != want {
		t.Errorf("a space after a NUL is a split point: %q", got)
	}
}

func TestP7xYamlFoldQuotedEscapeEndsBeforeLimit(t *testing.T) {
	text := l16Rep("a", 75) + `\x41` + l16Rep("a", 30)
	want := l16Rep("a", 75) + `\x41` + "\\\n" + l16Rep("a", 30)
	if got, _ := l16Fold(text, "", "quoted", yOpt{}); got != want {
		t.Errorf("a fold two units past an escape goes after it: %q", got)
	}
}

func TestP7xYamlLineLenOverShortText(t *testing.T) {
	if yLineLenOver("abc", 80, 0) {
		t.Errorf("a text shorter than the width has no long line")
	}
}

func TestP7xYamlFoldMoreIndentedTabStart(t *testing.T) {
	if got := yFoldMoreIndented("\tab\nc"); got != "\tabc" {
		t.Errorf("a tab-led first line is more indented: %q", got)
	}
}

func TestP7xYamlBlockStringEmpty(t *testing.T) {
	if got := yBlockString("", &yctx{}); got != "|\n" {
		t.Errorf("%q", got)
	}
}

func TestP7xYamlBlockStringLeadingSpaceHeader(t *testing.T) {
	if got := yBlockString(" a\nb", &yctx{}); got != "|1-\n a\nb" {
		t.Errorf("no indent: indicator 1: %q", got)
	}
	if got := yBlockString(" a", &yctx{indent: "  "}); got != "|2-\n   a" {
		t.Errorf("with an indent: indicator 2: %q", got)
	}
}

func TestP7xYamlBlockStringLeadingSpacesStayInBody(t *testing.T) {
	w := l16Rep("w", 30)
	got := yBlockString(" a\n"+w+" "+w+" "+w+" "+w, &yctx{})
	want := ">1-\n a\n" + w + " " + w + "\n" + w + " " + w
	if got != want {
		t.Errorf("the leading spaces belong to the folded body: %q", got)
	}
}

func TestP7xYamlInfinities(t *testing.T) {
	if got := jsNumberStringYAML(math.Inf(1)); got != ".inf" {
		t.Errorf("%q", got)
	}
	if got := jsNumberStringYAML(math.Inf(-1)); got != "-.inf" {
		t.Errorf("%q", got)
	}
	if got := jsNumberStringYAML(math.NaN()); got != ".nan" {
		t.Errorf("%q", got)
	}
}

func TestP7xYamlAnchorShiftsFoldColumn(t *testing.T) {
	text := l16Rep("a", 70) + " " + l16Rep("b", 5) + " c " + l16Rep("d", 30)
	p := &[]any{text}
	got, err := YamlStringify([]any{p, p})
	want := l16Rep("a", 70) + " " + l16Rep("b", 5) + "\n    c " + l16Rep("d", 30)
	if err != nil || !strings.Contains(got, want) {
		t.Errorf("an anchored item starts at column 4: %q %v", got, err)
	}
}

func TestP7xYamlRunRepanicsForeignPanics(t *testing.T) {
	defer func() {
		if r := recover(); r != "boom" {
			t.Errorf("a panic that is not an emit error must propagate, got %v", r)
		}
	}()
	_, _ = yRun(func(b *yBuilder) any { panic("boom") })
	t.Errorf("yRun must not swallow a foreign panic")
}

func TestP7xYamlDefsKeepNonMapEntries(t *testing.T) {
	got, err := ActionsDefsToYaml("n", []any{"a", "b"}, nil)
	if err != nil || got != "ns: n\nactions:\n  - a\n  - b\n" {
		t.Errorf("%q %v", got, err)
	}
}
