package pca

import "testing"

// A dot matches any unit except the four line terminators, and consumes exactly one unit.
func TestP5xJsreDotExcludesLineTerminators(t *testing.T) {
	if !l12bJSMatch(t, `^a.c$`, "abc") || !l12bJSMatch(t, `^a.c$`, "a‧c") || l12bJSMatch(t, `^a.c$`, "ac") || l12bJSMatch(t, `^a.c$`, "abbc") {
		t.Fatal("a dot is one unit")
	}
	for _, s := range []string{"\n", "\r", " ", " "} {
		if l12bJSMatch(t, `^a.c$`, "a"+s+"c") {
			t.Fatalf("a dot does not match %q", s)
		}
	}
}

// A compiled pattern is cached: the same pattern returns the same regexp, and the same refusal.
func TestP5xJsreCompileIsCached(t *testing.T) {
	re1, err1 := jsrCompile(`^p5x-cache-[a-c]+$`)
	re2, err2 := jsrCompile(`^p5x-cache-[a-c]+$`)
	if err1 != nil || err2 != nil || re1 == nil || re1 != re2 {
		t.Fatalf("one regexp per pattern: %v %v", err1, err2)
	}
	_, e1 := jsrCompile(`p5x(`)
	_, e2 := jsrCompile(`p5x(`)
	if e1 == nil || e1 != e2 {
		t.Fatalf("one refusal per pattern: %v %v", e1, e2)
	}
}
