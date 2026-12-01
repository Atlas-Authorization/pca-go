package pca

import (
	"strings"
	"testing"
)

// Two media types that normalise to the same type: the first listed (in sorted order) is the one used.
func TestM5xAimOpenAPIBodySameTypeFirstWins(t *testing.T) {
	rep, err := ActionImportOpenAPI(killAimOASPost(map[string]any{
		"application/json":              map[string]any{"schema": killAimObjSchema("j")},
		"application/json;charset=utf-8": map[string]any{"schema": killAimObjSchema("k")},
	}), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	p := killAimParams(t, rep)
	if _, has := p["j"]; !has || len(p) != 1 {
		t.Fatalf("params: %v", p)
	}
}

func TestM5xAimOpenAPIRenamedParamClipsAt80(t *testing.T) {
	name := strings.Repeat("a", 85) + " "
	sname := aimParamSeg(name)
	if sname == name {
		t.Fatal("precondition: the name is rewritten")
	}
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{"parameters": []any{map[string]any{"name": name, "in": "query"}}}, "/x"), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "renamed_param")
	want := "parameter '" + aimClip(name, 80) + "' is declared as '" + sname + "'"
	if len(td) != 1 || td[0].Message != want {
		t.Fatalf("todo: %v want %q", rep.Todo, want)
	}
}
