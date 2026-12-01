package pca

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// A single alias is kept.
func TestN7yFacadeSingleAliasIsKept(t *testing.T) {
	d := killAmBuiltin(t, "gmail.delete")
	d["aliases"] = []any{"only"}
	s, err := ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if err != nil || !reflect.DeepEqual(s["aliases"], []any{"only"}) {
		t.Fatalf("aliases: %v %v", s["aliases"], err)
	}
}

func TestN7yFacadeSpecsRowsInOrderAndErrors(t *testing.T) {
	a, b := killAmBuiltin(t, "gmail.delete"), killAmBuiltin(t, "stripe.charge")
	rows, err := ActionFacadeSpecs([]map[string]any{a, b}, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if err != nil || len(rows) != 2 || rows[0]["verb"] != "gmail.delete" || rows[1]["verb"] != "stripe.charge" {
		t.Fatalf("rows %v %v", rows, err)
	}
	bad := killAmBuiltin(t, "gmail.delete")
	bad["traits"] = []any{"zzz.unknown"}
	rows, err = ActionFacadeSpecs([]map[string]any{a, bad}, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if err == nil || rows != nil {
		t.Fatalf("a failing def fails the batch: %v %v", rows, err)
	}
}

// SchemaError returns the floor check's own text and never overwrites it when nothing panicked.
func TestN7yRule22SchemaErrorKeepsTheCheckText(t *testing.T) {
	for _, doc := range []map[string]any{{"verbs": []any{}}, {}} {
		want := schemaFloorError(doc, nil)
		if got := ActionRule22.SchemaError(doc, nil); got != want {
			t.Fatalf("doc %v: got %q want %q", doc, got, want)
		}
	}
}

func n7yImportCode(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// The token bound: positive bounds apply as given, zero and below mean the default.
func TestN7yParseGraphqlSdlTokenBound(t *testing.T) {
	const sdl = "type A { a: Int }"
	for _, mt := range []int{1, 3} {
		gs, err := ActionParseGraphqlSdl(sdl, mt)
		if gs != nil || n7yImportCode(err) != "import_limit" {
			t.Fatalf("bound %d: %v %v", mt, gs, err)
		}
	}
	for _, mt := range []int{0, -5, 100} {
		gs, err := ActionParseGraphqlSdl(sdl, mt)
		if err != nil || gs == nil {
			t.Fatalf("bound %d: %v %v", mt, gs, err)
		}
	}
}

// The default bound is exactly 2,000,000 tokens, the end-of-input token included.
func TestN7yParseGraphqlSdlDefaultBoundIsTwoMillion(t *testing.T) {
	_, err := ActionParseGraphqlSdl(strings.Repeat("a ", 1_999_999), 0)
	if n7yImportCode(err) == "import_limit" {
		t.Fatalf("1,999,999 tokens plus the end token fit the bound: %v", err)
	}
	_, err = ActionParseGraphqlSdl(strings.Repeat("a ", 2_000_000), 0)
	if n7yImportCode(err) != "import_limit" {
		t.Fatalf("2,000,000 tokens plus the end token exceed the bound: %v", err)
	}
}
