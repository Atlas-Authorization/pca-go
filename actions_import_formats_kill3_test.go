package pca

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestN3zAimOpenAPIScopesIgnoreNonStrings(t *testing.T) {
	opts := map[string]any{"ns": "api"}
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{"security": []any{map[string]any{"o": []any{"read", 5}}}}, "/x"), opts)
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "required_scope")
	if len(td) != 1 || td[0].Message != "requires scope: read" {
		t.Fatalf("a non-string scope is not listed: %v", rep.Todo)
	}
	rep, err = ActionImportOpenAPI(killAimOASGet(map[string]any{"security": []any{map[string]any{"o": []any{5}}}}, "/x"), opts)
	if err != nil {
		t.Fatal(err)
	}
	if td := killAimTodos(rep, "required_scope"); len(td) != 0 {
		t.Fatalf("only non-string scopes report nothing: %v", rep.Todo)
	}
}

func TestN3zAimOpenAPIOnlySwagger2ParamsFoldTheirSchema(t *testing.T) {
	param := map[string]any{"name": "q", "in": "query", "type": "integer"}
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{"parameters": []any{param}}, "/x"), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := killAimParams(t, rep)["q"].(map[string]any); p != nil && p["type"] == "integer" {
		t.Fatalf("an OpenAPI 3 parameter has no top-level type: %v", p)
	}
	doc := map[string]any{"swagger": "2.0", "paths": map[string]any{"/x": map[string]any{"get": map[string]any{
		"operationId": "getThing", "parameters": []any{param}}}}}
	rep, err = ActionImportOpenAPI(doc, map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := killAimParams(t, rep)["q"].(map[string]any); p == nil || p["type"] != "integer" {
		t.Fatalf("a Swagger 2 parameter keeps its type: %v", killAimParams(t, rep))
	}
}

func TestN3zAimAsyncAPIBindingChannelClipsAt250(t *testing.T) {
	ch := strings.Repeat("c", 300)
	doc := map[string]any{"asyncapi": "2.0.0", "channels": map[string]any{ch: map[string]any{"publish": map[string]any{
		"message": map[string]any{"payload": map[string]any{"type": "string"}}}}}}
	rep, err := ActionImportAsyncAPI(doc, map[string]any{"ns": "ev"})
	if err != nil || len(rep.Defs) != 1 {
		t.Fatalf("import: %v %v", err, rep)
	}
	b, _ := rep.Defs[0]["bindings"].(map[string]any)
	ab, _ := b["asyncapi"].(map[string]any)
	if got, _ := ab["channel"].(string); got != ch[:250] {
		t.Fatalf("binding channel has %d bytes", len(got))
	}
}

func n3zAsyncV3Chain(hops int) map[string]any {
	ops := map[string]any{"o": map[string]any{"$ref": "#/components/operations/h1"}}
	comp := map[string]any{}
	for i := 1; i < hops; i++ {
		comp["h"+string(rune('0'+i))] = map[string]any{"$ref": "#/components/operations/h" + string(rune('1'+i))}
	}
	comp["h"+string(rune('0'+hops))] = map[string]any{"action": "send", "channel": map[string]any{"$ref": "#/channels/ch"}}
	return map[string]any{"asyncapi": "3.0.0",
		"channels":   map[string]any{"ch": map[string]any{"address": "a/b", "messages": map[string]any{"m": map[string]any{"payload": killAimObjSchema("p")}}}},
		"operations": ops, "components": map[string]any{"operations": comp}}
}

func TestN3zAimAsyncAPIOperationRefDepth(t *testing.T) {
	opts := map[string]any{"ns": "ev", "limits": map[string]any{"max_ref_depth": json.Number("1")}}
	rep, err := ActionImportAsyncAPI(n3zAsyncV3Chain(2), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "ref_depth"); len(got) != 0 || len(rep.Defs) != 1 {
		t.Fatalf("a two-hop operation chain fits a depth limit of 1: %v %v", got, rep.Defs)
	}
	rep, err = ActionImportAsyncAPI(n3zAsyncV3Chain(3), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "ref_depth"); len(got) != 1 || len(rep.Defs) != 0 {
		t.Fatalf("a three-hop operation chain exceeds a depth limit of 1: %v %v", got, rep.Defs)
	}
}
