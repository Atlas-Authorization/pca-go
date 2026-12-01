package pca

import (
	"fmt"
	"strings"
	"testing"
)

func TestK7xGqlStringMayNotSpanLines(t *testing.T) {
	killGqlFail(t, "\"ab\ncd\"", "bad_source", "unterminated GraphQL string")
}

func TestK7xGqlNameCharacterClasses(t *testing.T) {
	for in, want := range map[string]string{
		"a9":     "[{name a9} {eof }]",
		"aZ":     "[{name aZ} {eof }]",
		"az":     "[{name az} {eof }]",
		"_A0z9Z": "[{name _A0z9Z} {eof }]",
	} {
		if got := fmt.Sprint(aimGqlLex(in, 10)); got != want {
			t.Errorf("%q: got %s want %s", in, got, want)
		}
	}
}

func TestK7xGqlUnterminatedArgumentList(t *testing.T) {
	killGqlFail(t, "type Query { f(a: Int", "bad_source", "GraphQL parse error: unterminated argument list")
}

func TestK7xGqlArgumentTypeNestingLimit(t *testing.T) {
	sdl := func(n int) string {
		return "type Query { f(a: " + strings.Repeat("[", n) + "Int" + strings.Repeat("]", n) + "): Int }"
	}
	killGqlImport(t, sdl(32))
	killGqlFail(t, sdl(33), "import_limit", "GraphQL type nesting is too deep")
}

func TestK7xGqlUnionDirectives(t *testing.T) {
	s := aimGqlParseSDL("union U @d = A | B\ntype T { a: Int }", 1000)
	if fmt.Sprint(s.order) != "[U T]" || s.types["U"].kind != "union" {
		t.Fatalf("schema: %v", s.order)
	}
}
