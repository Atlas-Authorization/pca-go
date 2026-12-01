package pca

import (
	"strings"
	"testing"
)

// Runes are written as literals, not through ySurBase, so a shifted base shows.
func TestK16xYamlFromUnitsPairBounds(t *testing.T) {
	if got := yFromUnits("\U00010000\U00010400"); got != "\U00010000" {
		t.Errorf("the first high and first low half recombine: %q", got)
	}
	if got := yFromUnits("\U00010000\U00010800"); got != "\xed\xa0\x80\xee\x80\x80" {
		t.Errorf("a rune past the low-half range does not pair: %q", got)
	}
}

func TestK16xYamlConsumeMoreIndentedPastNul(t *testing.T) {
	if got := yConsumeMoreIndented([]rune(" ab\x00cd\nx"), -1, 0); got != 6 {
		t.Errorf("a NUL does not end a more-indented line: %d", got)
	}
}

func TestK16xYamlFoldLeadingSpaceIsNoSplit(t *testing.T) {
	text := " " + strings.Repeat("b", 100)
	got, n := l16Fold(text, "", "flow", yOpt{})
	if got != text || n != 1 {
		t.Errorf("a leading space is not a split point: %q overflow=%d", got, n)
	}
}

func TestK16xYamlFoldQuotedAtColumnZeroAndOne(t *testing.T) {
	text := strings.Repeat("a", 30)
	ind := strings.Repeat(" ", 80)
	want := strings.Repeat("a", 29) + "\\\n" + ind + "a\\\n" + ind + strings.Repeat("a", 12)
	if got, _ := l16Fold(text, ind, "quoted", yOpt{}); got != want {
		t.Errorf("end at column 0: %q", got)
	}
	ind = strings.Repeat(" ", 79)
	want = strings.Repeat("a", 29) + "\\\n" + ind + strings.Repeat("a", 18) + "a\\\n" + ind + strings.Repeat("a", 11)
	if got, _ := l16Fold(text, ind, "quoted", yOpt{}); got != want {
		t.Errorf("end at column 1: %q", got)
	}
}

func TestK16xYamlLineLenOverLastLineAtLimit(t *testing.T) {
	if yLineLenOver("ab\ncdefg", 5, 0) {
		t.Error("a last line of exactly the width is not over it")
	}
	if !yLineLenOver("ab\ncdefgh", 5, 0) {
		t.Error("a last line one past the width is over it")
	}
}

func TestK16xYamlSingleQuotedDocMarkerIndent(t *testing.T) {
	if got := ySingleQuoted("x\n---", &yctx{}); got != "'x\n\n  ---'" {
		t.Errorf("%q", got)
	}
}

func TestK16xYamlFoldMoreIndentedTrailingNewlineSpace(t *testing.T) {
	if got := yFoldMoreIndented("a\n "); got != "a " {
		t.Errorf("%q", got)
	}
}

func TestK16xYamlPlainOnlyQuotesTagLikeStringsWhenActual(t *testing.T) {
	if got := yPlain("true", &yctx{}); got != "true" {
		t.Errorf("a non-string context keeps it plain: %q", got)
	}
	if got := yPlain("true", &yctx{actualString: true}); got != `"true"` {
		t.Errorf("a string context quotes it: %q", got)
	}
}

func TestK16xYamlSingleItemSliceIsShared(t *testing.T) {
	s := []any{"x"}
	m := map[string]any{"a": s, "b": s}
	recordKeyOrder(m, []string{"a", "b"})
	got, err := YamlStringify(m)
	if err != nil || got != "a: &a1\n  - x\nb: *a1\n" {
		t.Errorf("%q %v", got, err)
	}
}

func TestK16xYamlRefusesUnknownTypes(t *testing.T) {
	_, err := YamlStringify(struct{}{})
	if err == nil || !strings.Contains(err.Error(), "cannot write a struct {} as YAML") {
		t.Errorf("%v", err)
	}
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Error("stringifying a node of an unknown type must panic")
			} else if _, ok := r.(yEmitErr); !ok {
				t.Errorf("panic %v", r)
			}
		}()
		yStringify(42, &yctx{anchors: map[string]bool{}})
	}()
}

func TestK16xYamlAliasAsImplicitKeyHasTrailingSpace(t *testing.T) {
	ctx := &yctx{anchors: map[string]bool{"a1": true}, implicitKey: true}
	if got := yStringify(&yAlias{"a1"}, ctx); got != "*a1 " {
		t.Errorf("%q", got)
	}
}

func TestK16xYamlKeyLengthLimitForExplicitKeys(t *testing.T) {
	got, err := YamlStringify(map[string]any{strings.Repeat("k", 1025): "v"})
	if err != nil || !strings.HasPrefix(got, "? "+strings.Repeat("k", 1025)+"\n: v") {
		t.Errorf("a 1025 unit key is written explicitly: %.40q %v", got, err)
	}
	got, err = YamlStringify(map[string]any{strings.Repeat("k", 1024): "v"})
	if err != nil || !strings.HasPrefix(got, strings.Repeat("k", 1024)+": v") {
		t.Errorf("a 1024 unit key stays implicit: %.40q %v", got, err)
	}
}
