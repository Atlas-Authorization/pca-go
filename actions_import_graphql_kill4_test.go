package pca

import (
	"strings"
	"testing"
)

func TestP1xGqlBlockStringEscapedQuotes(t *testing.T) {
	toks := aimGqlLex(`"""a\"""b"""`, 10)
	if len(toks) != 2 || toks[0].t != "str" || toks[0].v != `a"""b` {
		t.Fatalf("an escaped triple quote is kept inside the block string: %+v", toks)
	}
}

func TestP1xGqlUnterminatedBlockString(t *testing.T) {
	for _, src := range []string{`"""abc`, `"""`, `"""abc""`} {
		killGqlFail(t, src, "bad_source", "unterminated GraphQL block string")
	}
}

func TestP1xGqlExpectedColonNamesTheClippedToken(t *testing.T) {
	killGqlFail(t, "type Query { f "+strings.Repeat("x", 40)+" }", "bad_source",
		"GraphQL parse error: expected ':' near '"+strings.Repeat("x", 30)+"'")
}

func TestP1xGqlDirectiveAndDefaultNesting(t *testing.T) {
	list := func(n int) string { return strings.Repeat("[", n) + "1" + strings.Repeat("]", n) }
	obj := func(n int) string { return strings.Repeat("{a: ", n) + "1" + strings.Repeat("}", n) }
	const tooDeep = "GraphQL value nesting is too deep"
	for name, sdl := range map[string]func(n int) string{
		"directive argument": func(n int) string { return "type Query @d(a: " + list(n) + ") { f: Int }" },
		"input default":      func(n int) string { return "input I { a: Int = " + list(n) + " }\ntype Query { f: Int }" },
		"object default":     func(n int) string { return "type Query { f(a: Int = " + obj(n) + "): Int }" },
		"object in object":   func(n int) string { return "type Query @d(a: " + obj(n) + ") { f: Int }" },
	} {
		killGqlImport(t, sdl(32))
		_, err := ActionImportGraphQL(sdl(33), killGqlOpts)
		if ce, ok := err.(*CodedError); !ok || ce.Code != "import_limit" || ce.Msg != tooDeep {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestP1xGqlDirectivesOnArgumentsAndSchema(t *testing.T) {
	killGqlImport(t, "type Query { f(a: Int @d, b: Int @d(x: 1)): Int }")
	killGqlImport(t, "schema @d { query: Query }\ntype Query { f: Int }")
}

func TestP1xGqlImplementsMayStartWithAmpersand(t *testing.T) {
	killGqlImport(t, "interface I { f: Int }\ninterface J { f: Int }\ntype Query implements & I & J { f: Int }")
}

func TestP1xGqlIntrospectionSkipsNamelessFields(t *testing.T) {
	doc := killGqlIntroDoc(map[string]any{"name": "Query", "kind": "OBJECT", "fields": []any{
		map[string]any{"description": "no name"},
		"not a map",
		map[string]any{"name": "f", "args": []any{}, "type": map[string]any{"kind": "SCALAR", "name": "Int"}},
	}})
	fs := aimGqlFromIntrospection(doc).types["Query"].fields
	if len(fs) != 1 || fs[0].name != "f" {
		t.Fatalf("fields: %+v", fs)
	}
}

func TestP1xGqlUnknownTypeNoteClipsTheName(t *testing.T) {
	name := strings.Repeat("U", 70)
	rep := killGqlImport(t, "type Query { f(a: "+name+"): Int }")
	want := "type '" + strings.Repeat("U", 60) + "' is not defined in the schema (declared string)"
	found := false
	for _, td := range rep.Todo {
		if td.Code == "unknown_type" && td.Message == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("todo: %+v", rep.Todo)
	}
}

func TestP1xGqlTodoWhereClipsTheFieldName(t *testing.T) {
	name := "getThing" + strings.Repeat("x", 92)
	rep := killGqlImport(t, "type Query { "+name+"(a: Missing): Int }")
	want := "query " + name[:80] + "(a)"
	found := false
	for _, td := range rep.Todo {
		if td.Code == "unknown_type" && td.Where == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("todo: %+v", rep.Todo)
	}
}

func TestP1xGqlTitleIsTheFirstDescriptionLine(t *testing.T) {
	rep := killGqlImport(t, "type Query {\n\"\"\"first line\nsecond line\"\"\"\ngetThing: Int }")
	if len(rep.Defs) != 1 || rep.Defs[0]["title"] != "first line" {
		t.Fatalf("defs: %+v", rep.Defs)
	}
}

// The source may have exactly 2,000,000 tokens (the end marker included); one more is refused.
func TestP1xGqlTokenLimitIsTwoMillion(t *testing.T) {
	text := `"d" ` + strings.Repeat("scalar S ", 999_999)
	if _, err := ActionImportGraphQL(text, killGqlOpts); err != nil {
		t.Fatalf("1,999,999 tokens and the end marker are within the limit: %v", err)
	}
}
