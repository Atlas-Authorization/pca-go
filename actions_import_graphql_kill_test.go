package pca

import (
	"fmt"
	"strings"
	"testing"
)

var killGqlOpts = map[string]any{"ns": "gq"}

func killGqlImport(t *testing.T, src any) *ActionImportReport {
	t.Helper()
	rep, err := ActionImportGraphQL(src, killGqlOpts)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	return rep
}

func killGqlFail(t *testing.T, src any, code, msg string) {
	t.Helper()
	_, err := ActionImportGraphQL(src, killGqlOpts)
	ce, ok := err.(*CodedError)
	if !ok || ce.Code != code || ce.Msg != msg {
		t.Fatalf("want %s %q, got %v", code, msg, err)
	}
}

func killGqlIntroDoc(types ...any) map[string]any {
	return map[string]any{"__schema": map[string]any{"queryType": map[string]any{"name": "Query"}, "types": types}}
}

func killGqlNested(kind string, n int) map[string]any {
	cur := map[string]any{"kind": "SCALAR", "name": "Int"}
	for i := 0; i < n; i++ {
		cur = map[string]any{"kind": kind, "ofType": cur}
	}
	return cur
}

func killGqlQueryWith(typ any) map[string]any {
	return killGqlIntroDoc(map[string]any{"name": "Query", "kind": "OBJECT", "fields": []any{
		map[string]any{"name": "f", "args": []any{}, "type": typ},
	}})
}

func TestKillGqlSchemaSetKeepsOneOrderEntry(t *testing.T) {
	a := map[string]any{"name": "A", "kind": "OBJECT", "fields": []any{}}
	s := aimGqlFromIntrospection(killGqlIntroDoc(a, a))
	if len(s.order) != 1 || s.order[0] != "A" {
		t.Fatalf("order: %v", s.order)
	}
}

func TestKillGqlLexUnterminatedStrings(t *testing.T) {
	killGqlFail(t, "\"\\", "bad_source", "unterminated GraphQL string")
	killGqlFail(t, "\"abc", "bad_source", "unterminated GraphQL string")
}

func TestKillGqlLexNumbersAndSpread(t *testing.T) {
	for in, want := range map[string]string{
		"19":    "[{int 19} {eof }]",
		"...":   "[{punct ...} {eof }]",
		"...a":  "[{punct ...} {name a} {eof }]",
		"... a": "[{punct ...} {name a} {eof }]",
	} {
		if got := fmt.Sprint(aimGqlLex(in, 10)); got != want {
			t.Fatalf("%q: got %s want %s", in, got, want)
		}
	}
}

func TestKillGqlParseErrors(t *testing.T) {
	long := strings.Repeat("1", 40)
	killGqlFail(t, "type "+long+" { a: Int }", "bad_source", "GraphQL parse error: expected a name near '"+strings.Repeat("1", 30)+"'")
	kw := strings.Repeat("k", 38)
	killGqlFail(t, kw, "bad_source", "GraphQL parse error: unsupported definition '"+strings.Repeat("k", 30)+"' (only type-system definitions are imported)")
	killGqlFail(t, "type Query { f(a: Int = ): Int }", "bad_source", "GraphQL parse error: unexpected ')'")
	killGqlFail(t, "type Query { a: Int", "bad_source", "GraphQL parse error: unterminated field list")
	killGqlFail(t, "input I { a(x: Int): Int }", "bad_source", "GraphQL parse error: expected ':' near '('")
}

func TestKillGqlValueNestingLimit(t *testing.T) {
	sdl := func(n int) string {
		return "type Query { f(a: Int = " + strings.Repeat("[", n) + "1" + strings.Repeat("]", n) + "): Int }"
	}
	killGqlImport(t, sdl(32))
	killGqlFail(t, sdl(33), "import_limit", "GraphQL value nesting is too deep")
}

func TestKillGqlUnionWithoutMembersAndEnumDescriptions(t *testing.T) {
	s := aimGqlParseSDL("union U\ntype T { a: Int }", 1000)
	if fmt.Sprint(s.order) != "[U T]" || s.types["U"].kind != "union" || s.types["T"].kind != "object" {
		t.Fatalf("schema: %v", s.order)
	}
	e := aimGqlParseSDL(`enum E { "d" A "e" B }`, 1000)
	if fmt.Sprint(e.types["E"].values) != "[A B]" {
		t.Fatalf("values: %v", e.types["E"].values)
	}
}

func TestKillGqlIntrospectionTypeDepth(t *testing.T) {
	for _, kind := range []string{"NON_NULL", "LIST"} {
		killGqlImport(t, killGqlQueryWith(killGqlNested(kind, 16)))
		killGqlFail(t, killGqlQueryWith(killGqlNested(kind, 17)), "bad_source", "malformed introspection type reference")
	}
}

func TestKillGqlIntrospectionSkipsNamelessArguments(t *testing.T) {
	doc := killGqlIntroDoc(map[string]any{"name": "Query", "kind": "OBJECT", "fields": []any{
		map[string]any{"name": "f", "args": []any{
			map[string]any{"description": "no name"},
			map[string]any{"name": "x", "type": map[string]any{"kind": "SCALAR", "name": "Int"}},
		}, "type": map[string]any{"kind": "SCALAR", "name": "Int"}},
	}})
	f := aimGqlFromIntrospection(doc).types["Query"].fields[0]
	if len(f.args) != 1 || f.args[0].name != "x" {
		t.Fatalf("args: %+v", f.args)
	}
}

func TestKillGqlCustomScalarIsAString(t *testing.T) {
	rep := killGqlImport(t, "scalar JSON\ntype Query { f(a: JSON): Int }")
	for _, td := range rep.Todo {
		if td.Code == "output_type" {
			t.Fatalf("a custom scalar is a valid argument type: %+v", td)
		}
	}
	if len(rep.Defs) != 1 {
		t.Fatalf("defs: %d", len(rep.Defs))
	}
}

func TestKillGqlOutputTypeArgumentNote(t *testing.T) {
	name := strings.Repeat("O", 70)
	rep := killGqlImport(t, "type "+name+" { x: Int }\ntype Query { f(a: "+name+"): Int }")
	var got []ActionImportTodo
	for _, td := range rep.Todo {
		if td.Code == "output_type" {
			got = append(got, td)
		}
	}
	want := "type '" + strings.Repeat("O", 60) + "' is an output type and cannot be an argument (declared string)"
	if len(got) != 1 || got[0].Where != "query f(a)" || got[0].Message != want {
		t.Fatalf("todo: %+v", got)
	}
}

func TestKillGqlEqualFieldNamesKeepSourceOrder(t *testing.T) {
	rep := killGqlImport(t, `type Query { "first" f: Int "second" f: Int }`)
	var descs []string
	for _, d := range rep.Defs {
		s, _ := d["description"].(string)
		descs = append(descs, s)
	}
	if fmt.Sprint(descs) != "[first second]" {
		t.Fatalf("descriptions: %v", descs)
	}
}
