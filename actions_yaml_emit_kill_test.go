package pca

import (
	"strings"
	"testing"
)

func TestL2EYamlSliceBounds(t *testing.T) {
	r := []rune("abcde")
	cases := []struct {
		a, b int
		want string
	}{{-2, 5, "de"}, {0, -1, "abcd"}, {-10, 2, "ab"}, {0, -10, ""}, {0, 0, ""}, {5, 9, ""}, {2, 9, "cde"}}
	for _, c := range cases {
		if got := string(ySlice(r, c.a, c.b)); got != c.want {
			t.Errorf("ySlice(%d,%d)=%q want %q", c.a, c.b, got, c.want)
		}
	}
}

func TestL2EYamlLineTerminators(t *testing.T) {
	for r, want := range map[rune]bool{'\n': true, '\r': true, 0x2028: true, 0x2029: true, 0x202A: false, 'a': false} {
		if yIsLT(r) != want {
			t.Errorf("yIsLT(%U) must be %v", r, want)
		}
	}
}

func TestL2EYamlJSONStringEscapes(t *testing.T) {
	if got := yJSONString("\f\r"); got != `"\f\r"` {
		t.Errorf("%s", got)
	}
	if got := yJSONString(string(rune(ySurBase + 0x400))); got != `"\udc00"` {
		t.Errorf("a lone low half at the start is escaped: %s", got)
	}
}

func TestL2EYamlFromUnitsPairing(t *testing.T) {
	if got := yFromUnits(yToUnits("\U0001F600")); got != "\U0001F600" {
		t.Errorf("a surrogate pair recombines: %q", got)
	}
	hi, lo := string(rune(ySurBase)), string(rune(ySurBase+0x400))
	if got := yFromUnits(hi); got != "\xed\xa0\x80" {
		t.Errorf("a lone high half at the end: %q", got)
	}
	if got := yFromUnits(hi + "a"); got != "\xed\xa0\x80a" {
		t.Errorf("a high half before a plain unit: %q", got)
	}
	if got := yFromUnits(lo + lo); got != "\xed\xb0\x80\xed\xb0\x80" {
		t.Errorf("two lone low halves stay apart: %q", got)
	}
}

func TestL2EYamlFoldWidths(t *testing.T) {
	words := []string{"aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc", "dddddddddd", "eeeeeeeeee", "ffffffffff", "gggggggggg", "hhhhhhhhhh", "iiiiiiiiii", "jjjjjjjjjj"}
	got := yFold(strings.Join(words, " "), "", "flow", yOpt{}, nil)
	want := strings.Join(words[:7], " ") + "\n" + strings.Join(words[7:], " ")
	if got != want {
		t.Errorf("an 80 column fold: %q", got)
	}
	indent := strings.Repeat(" ", 70)
	got = yFold("aaaaaaaaaa bbbbbbbbbb cccccc", indent, "flow", yOpt{}, nil)
	if want = "aaaaaaaaaa\n" + indent + "bbbbbbbbbb cccccc"; got != want {
		t.Errorf("a deep indent keeps at least 20 columns of content: %q", got)
	}
}
