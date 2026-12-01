package pca

import "testing"

// A back-reference (\1 to \9) is refused, in and out of a class; \0 and \k are not back-references.
func TestK11xJsreBackReferencesRefused(t *testing.T) {
	for _, pat := range []string{`(a)\1`, `\9`, `[\1]`, `[\5]`} {
		l12bJSErr(t, pat, "Invalid regular expression: back-references are not supported")
	}
	if !l12bJSMatch(t, `^\k$`, "k") {
		t.Fatal(`\k is the literal letter`)
	}
	if !l12bJSMatch(t, `^\0$`, "\x00") {
		t.Fatal(`\0 is NUL`)
	}
}
