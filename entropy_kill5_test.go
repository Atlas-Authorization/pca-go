package pca

import (
	"bytes"
	"testing"
)

func TestP1xEntropyJSSpaceFixedWidthRange(t *testing.T) {
	for _, r := range []rune{0x2000, 0x2005, 0x200a} {
		if !entropyIsJSSpace(r) {
			t.Errorf("U+%04X is whitespace", r)
		}
	}
	for _, r := range []rune{0x1fff, 0x200b} {
		if entropyIsJSSpace(r) {
			t.Errorf("U+%04X is not whitespace", r)
		}
	}
}

func TestP1xEntropyPercentEncodeFirstMemberOfTheSet(t *testing.T) {
	// the member at index 0 of the set is encoded like any other
	if got := entropyPercentEncode("a~b", "~"); got != "a%7Eb" {
		t.Fatalf("got %q", got)
	}
	if got := entropyPercentEncode("a~b", "b~"); got != "a%7E%62" {
		t.Fatalf("got %q", got)
	}
}

func TestP1xEntropyBuildURLDropsTabsAndNewlinesInsideTheQuery(t *testing.T) {
	got, err := entropyBuildURL("https://h.example/p?a=b\tc\nd#f\ng", "length", 4, nil)
	if err != nil || got != "https://h.example/p?a=bcd&length=4#fg" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestP1xEntropyMixQuantumLengthAbove2Pow23(t *testing.T) {
	local, quantum := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 1<<23)
	got, err := MixEntropy(local, quantum, MixOptions{Length: 32})
	if err != nil || !bytes.Equal(got, l2cMixExpect(t, local, quantum, 32)) {
		t.Fatalf("an 8 MiB quantum input differs from the specified construction: %v", err)
	}
}
