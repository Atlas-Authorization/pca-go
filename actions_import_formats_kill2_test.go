package pca

import (
	"strings"
	"testing"
)

func n3yOpenAPIBinding(t *testing.T, rep *ActionImportReport) map[string]any {
	t.Helper()
	if len(rep.Defs) != 1 {
		t.Fatalf("want 1 def, got %d (todo %v)", len(rep.Defs), rep.Todo)
	}
	b, _ := rep.Defs[0]["bindings"].(map[string]any)
	oa, _ := b["openapi"].(map[string]any)
	return oa
}

func TestN3yAimOpenAPIParamNameClipsAt60(t *testing.T) {
	name := strings.Repeat("n", 70)
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{"parameters": []any{map[string]any{"name": name, "in": "cookie"}}}, "/x"), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "param_location")
	want := "cookie parameter '" + strings.Repeat("n", 60) + "' is not an action parameter (path, query and body only)"
	if len(td) != 1 || td[0].Message != want {
		t.Fatalf("todo: %v", rep.Todo)
	}
}

func TestN3yAimOpenAPIBodyTypeShowsThreeTypes(t *testing.T) {
	rep, err := ActionImportOpenAPI(killAimOASPost(map[string]any{"a/1": map[string]any{}, "b/2": map[string]any{}, "c/3": map[string]any{}, "d/4": map[string]any{}}), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "body_type")
	if len(td) != 1 || strings.Count(td[0].Message, "/") != 3 || strings.Contains(td[0].Message, "(a/1, b/2, c/3, d/4)") {
		t.Fatalf("only three media types are listed: %v", rep.Todo)
	}
}

func TestN3yAimOpenAPIOperationIDLength(t *testing.T) {
	opts := map[string]any{"ns": "api"}
	ok200 := strings.Repeat("o", 200)
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{"operationId": ok200}, "/x"), opts)
	if err != nil {
		t.Fatal(err)
	}
	if id := n3yOpenAPIBinding(t, rep)["operationId"]; id != ok200 {
		t.Fatalf("a 200-char operationId is used: %v", id)
	}
	for name, id := range map[string]string{"201 chars": strings.Repeat("o", 201), "empty": ""} {
		rep, err = ActionImportOpenAPI(killAimOASGet(map[string]any{"operationId": id}, "/x"), opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := n3yOpenAPIBinding(t, rep)["operationId"]; got != "get_/x" {
			t.Fatalf("%s is not an operationId: %v", name, got)
		}
	}
}

func TestN3yAimOpenAPIPathVerbUsesTheLastTwoNouns(t *testing.T) {
	doc := map[string]any{"openapi": "3.0.0", "paths": map[string]any{"/orders/items/lines": map[string]any{"get": map[string]any{}}}}
	rep, err := ActionImportOpenAPI(doc, map[string]any{"ns": "api"})
	if err != nil || len(rep.Defs) != 1 {
		t.Fatalf("import: %v %v", err, rep)
	}
	verb, _ := rep.Defs[0]["verb"].(string)
	if !strings.Contains(verb, "items") || !strings.Contains(verb, "lines") || strings.Contains(verb, "orders") {
		t.Fatalf("verb %q", verb)
	}
}

func TestN3yAimOpenAPITitleSkipsAnEmptySummary(t *testing.T) {
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{"operationId": "getThing", "summary": ""}, "/x"), map[string]any{"ns": "api"})
	if err != nil || len(rep.Defs) != 1 {
		t.Fatalf("import: %v %v", err, rep)
	}
	if title := rep.Defs[0]["title"]; title != "getThing" {
		t.Fatalf("title %v", title)
	}
}
