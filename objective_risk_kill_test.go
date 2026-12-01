package pca

import (
	"math"
	"testing"
)

func TestObjClamp01Kill(t *testing.T) {
	for _, c := range []struct{ in, want float64 }{{math.NaN(), 1}, {math.Inf(1), 1}, {math.Inf(-1), 1}, {-0.5, 0}, {0, 0}, {0.25, 0.25}, {1, 1}, {1.5, 1}} {
		if got := objClamp01(c.in); got != c.want {
			t.Fatalf("objClamp01(%v) = %v", c.in, got)
		}
	}
	if !math.Signbit(objClamp01(math.Copysign(0, -1))) {
		t.Fatal("a negative zero passes through unchanged")
	}
}

func TestObjLowerFinalSigma(t *testing.T) {
	const sigma, final, small = "Σ", "ς", "σ"
	for in, want := range map[string]string{
		"Α" + sigma:                      "α" + final,
		"Α" + sigma + "Α":           "α" + small + "α",
		sigma:                                 small,
		"Α" + sigma + " ":                "α" + final + " ",
		" " + sigma:                           " " + small,
		"Α.Σ":                       "α." + final,
		"Α" + sigma + ".":                "α" + final + ".",
		"Α" + sigma + ".Β":          "α" + small + ".β",
		"Α" + sigma + "́":           "α" + final + "́",
		"Α" + sigma + "́Β":     "α" + small + "́β",
		"Ά" + sigma:                "ά" + final,
		"İ":                              "i̇",
		"ABC":                                 "abc",
		"Ά.'" + sigma:              "ά.'" + final,
	} {
		if got := objLower(in); got != want {
			t.Fatalf("objLower(%q) = %q, want %q", in, got, want)
		}
	}
	// every explicitly listed case-ignorable character is skipped on both sides of the sigma
	for _, c := range []rune{'\'', '.', ':', 0xB7, 0x2018, 0x2019, 0x2024, 0x2027, 0xFE13, 0xFE52, 0xFE55, 0xFF07, 0xFF0E, 0xFF1A} {
		if !objCaseIgnorable(c) {
			t.Fatalf("U+%04X must be case-ignorable", c)
		}
		s := string(c)
		if got := objLower("Α" + s + sigma + s + "Β"); got != "α"+s+small+s+"β" {
			t.Fatalf("U+%04X after: %q", c, got)
		}
		if got := objLower("Β" + s + sigma); got != "β"+s+final {
			t.Fatalf("U+%04X before: %q", c, got)
		}
	}
	for _, c := range []rune{'a', ' ', 0xB6, 0xB5, 0x2017, 0x201A, 0xFF0D, 0xFF0F} {
		if objCaseIgnorable(c) {
			t.Fatalf("U+%04X must not be case-ignorable", c)
		}
	}
	if !objCased('a') || !objCased('A') || objCased('1') || objCased(' ') || !objCased(0x2160) || !objCased(0xAA) {
		t.Fatal("objCased")
	}
}

func TestObjMaxComponentClampsDims(t *testing.T) {
	one := objMaxComponent(1)
	if objMaxComponent(0) != one || objMaxComponent(-7) != one || math.IsInf(one, 0) || one != math.Floor(math.Sqrt(9007199254740991.0/2)) {
		t.Fatalf("%v", one)
	}
	if got := objMaxComponent(256); got != math.Floor(math.Sqrt(9007199254740991.0/512)) {
		t.Fatalf("%v", got)
	}
}
