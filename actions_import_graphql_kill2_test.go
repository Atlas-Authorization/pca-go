package pca

import (
	"fmt"
	"strings"
	"testing"
)

func TestN6yGqlLexTokenLimit(t *testing.T) {
	if got := fmt.Sprint(aimGqlLex("a b", 3)); got != "[{name a} {name b} {eof }]" {
		t.Fatalf("exactly the limit: %s", got)
	}
	defer func() {
		th, ok := recover().(aimThrow)
		if !ok || th.err == nil {
			t.Fatalf("too many tokens must throw: %v", th)
		}
	}()
	aimGqlLex("a b c", 2)
}

func TestN6yGqlLexNumberDigitsAndCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"0":          "[{int 0} {eof }]",
		"9":          "[{int 9} {eof }]",
		"-1.5e+3E-2": "[{int -1.5e+3E-2} {eof }]",
		"a0":         "[{name a0} {eof }]",
	} {
		if got := fmt.Sprint(aimGqlLex(in, 10)); got != want {
			t.Errorf("%q: got %s want %s", in, got, want)
		}
	}
}

func TestN6yGqlParserEndOfInputAndDescriptions(t *testing.T) {
	p := &aimGqlParser{toks: aimGqlLex("", 10)}
	p.next()
	p.next()
	if p.cur().t != "eof" {
		t.Fatalf("the parser never moves past the end: %v", p.cur())
	}
	p = &aimGqlParser{toks: aimGqlLex(`"hi" x`, 10)}
	if s, ok := p.desc(); !ok || s != "hi" {
		t.Fatalf("a description: %q %v", s, ok)
	}
	if s, ok := p.desc(); ok || s != "" {
		t.Fatalf("a name is not a description: %q %v", s, ok)
	}
}

func TestN6yGqlDirectivesOnScalarAndEnum(t *testing.T) {
	killGqlImport(t, "scalar Date @specifiedBy(url: \"x\")\ntype Query { f(a: Date): Int }")
	killGqlImport(t, "enum E @tag(a: 1) { A B }\ntype Query { f(a: E): Int }")
	killGqlFail(t, "enum E { A", "bad_source", "GraphQL parse error: unterminated enum")
}

func TestN6yGqlRecursiveInputNote(t *testing.T) {
	name := strings.Repeat("R", 70)
	rep := killGqlImport(t, "input "+name+" { self: "+name+" }\ntype Query { f(a: "+name+"): Int }")
	want := "input type '" + strings.Repeat("R", 60) + "' is recursive (declared string; refine or drop)"
	found := false
	for _, td := range rep.Todo {
		if td.Code == "cyclic_ref" && td.Message == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("todo: %+v", rep.Todo)
	}
}

func TestN6yGqlFieldNameIsClippedInTheBinding(t *testing.T) {
	// A leading action word keeps the verb valid, so the 211-char name is emitted and only the binding is clipped.
	name := "getCustomer" + strings.Repeat("x", 200)
	rep := killGqlImport(t, "type Query { "+name+": Int }")
	if len(rep.Defs) != 1 {
		t.Fatalf("want 1 def, got %d (todo %+v)", len(rep.Defs), rep.Todo)
	}
	b, _ := rep.Defs[0]["bindings"].(map[string]any)
	g, _ := b["graphql"].(map[string]any)
	if got, _ := g["field"].(string); got != name[:200] {
		t.Fatalf("binding field has %d chars", len(got))
	}
}
