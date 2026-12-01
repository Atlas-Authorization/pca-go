package pca

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func p3xLimit1() map[string]any {
	return map[string]any{"max_ref_depth": json.Number("1")}
}

// p3xPathRefChain is a path item reached through `refs` $ref hops (the path entry itself is the first one).
func p3xPathRefChain(refs int) map[string]any {
	comp := map[string]any{}
	for i := 1; i <= refs; i++ {
		name := "P" + strconv.Itoa(i)
		if i < refs {
			comp[name] = map[string]any{"$ref": "#/components/pathItems/P" + strconv.Itoa(i+1)}
		} else {
			comp[name] = map[string]any{"get": map[string]any{"operationId": "getThing"}}
		}
	}
	return map[string]any{"openapi": "3.0.0",
		"paths":      map[string]any{"/a": map[string]any{"$ref": "#/components/pathItems/P1"}},
		"components": map[string]any{"pathItems": comp}}
}

func TestP3xAimOpenAPIPathRefChainDepthBoundary(t *testing.T) {
	opts := map[string]any{"ns": "api", "limits": p3xLimit1()}
	rep, err := ActionImportOpenAPI(p3xPathRefChain(2), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "cyclic_ref"); len(got) != 0 || len(rep.Defs) != 1 {
		t.Fatalf("a two-hop chain fits a depth limit of 1: %v %v", got, rep.Todo)
	}
	rep, err = ActionImportOpenAPI(p3xPathRefChain(3), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "cyclic_ref"); len(got) != 1 || len(rep.Defs) != 0 {
		t.Fatalf("a three-hop chain exceeds a depth limit of 1: %v %v", got, rep.Defs)
	}
}

func TestP3xAimOpenAPIRootPathHasNoTrailingParam(t *testing.T) {
	doc := map[string]any{"openapi": "3.0.0", "paths": map[string]any{"/": map[string]any{"get": map[string]any{"operationId": "getRoot"}}}}
	rep, err := ActionImportOpenAPI(doc, map[string]any{"ns": "api"})
	if err != nil || len(rep.Defs) != 1 {
		t.Fatalf("import: %v %v", err, rep)
	}
	res, _ := rep.Defs[0]["resource"].(map[string]any)
	if res["scope"] != "set" {
		t.Fatalf("a path with no segments does not end in a parameter: %v", res)
	}
}

func TestP3xAimSwagger2ParamWithSchemaOrBodyIsKept(t *testing.T) {
	op := func(param map[string]any) map[string]any {
		return map[string]any{"swagger": "2.0", "paths": map[string]any{"/x": map[string]any{"get": map[string]any{
			"operationId": "getThing", "parameters": []any{param}}}}}
	}
	rep, err := ActionImportOpenAPI(op(map[string]any{"name": "q", "in": "query", "schema": map[string]any{"type": "integer"}}), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := killAimParams(t, rep)["q"].(map[string]any); p == nil || p["type"] != "integer" {
		t.Fatalf("a parameter that already has a schema keeps it: %v", killAimParams(t, rep))
	}
	rep, err = ActionImportOpenAPI(op(map[string]any{"name": "b", "in": "body"}), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "body_shape"); len(got) != 0 {
		t.Fatalf("a body parameter without a schema declares no body: %v", got)
	}
}

func TestP3xAimOpenAPIFirstPlusJSONTypeWins(t *testing.T) {
	rep, err := ActionImportOpenAPI(killAimOASPost(map[string]any{
		"application/vnd.a+json": map[string]any{"schema": killAimObjSchema("a")},
		"application/vnd.b+json": map[string]any{"schema": killAimObjSchema("b")},
	}), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	p := killAimParams(t, rep)
	if _, has := p["a"]; !has || len(p) != 1 {
		t.Fatalf("params: %v", p)
	}
}

func TestP3xAimOpenAPIBodyTypeTodoClipsEachTypeAt40(t *testing.T) {
	key := "text/" + strings.Repeat("k", 60)
	rep, err := ActionImportOpenAPI(killAimOASPost(map[string]any{key: map[string]any{}}), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "body_type")
	want := "request body media types (" + key[:40] + ") are not form or JSON; the body is not declared"
	if len(td) != 1 || td[0].Message != want {
		t.Fatalf("todo: %v", rep.Todo)
	}
}

func TestP3xAimOpenAPIFalsyParamDescriptionKeepsTheSchemasOwn(t *testing.T) {
	doc := killAimOASGet(map[string]any{"parameters": []any{map[string]any{
		"name": "q", "in": "query", "description": "", "schema": map[string]any{"$ref": "#/components/schemas/S"}}}}, "/x")
	doc["components"] = map[string]any{"schemas": map[string]any{"S": map[string]any{"type": "string", "description": "T"}}}
	rep, err := ActionImportOpenAPI(doc, map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := killAimParams(t, rep)["q"].(map[string]any); p == nil || p["description"] != "T" {
		t.Fatalf("an empty parameter description does not replace the schema's: %v", killAimParams(t, rep))
	}
}

func TestP3xAimOpenAPIParamSchemaStartsAtDepthZero(t *testing.T) {
	doc := killAimOASGet(map[string]any{"parameters": []any{map[string]any{
		"name": "q", "in": "query", "schema": map[string]any{"$ref": "#/components/schemas/S"}}}}, "/x")
	doc["components"] = map[string]any{"schemas": map[string]any{"S": map[string]any{"type": "string"}}}
	rep, err := ActionImportOpenAPI(doc, map[string]any{"ns": "api", "limits": p3xLimit1()})
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "ref_depth"); len(got) != 0 {
		t.Fatalf("one hop is within a depth limit of 1: %v", got)
	}
	if _, has := killAimParams(t, rep)["q"]; !has {
		t.Fatalf("param q missing: %v", rep.Todo)
	}
}

func TestP3xAimOpenAPIIdempotencyKeyClashDropsTheKeyParam(t *testing.T) {
	doc := map[string]any{"openapi": "3.0.0", "paths": map[string]any{"/items": map[string]any{"post": map[string]any{
		"operationId": "makeItem",
		"parameters":  []any{map[string]any{"name": "Idempotency-Key", "in": "header"}},
		"requestBody": map[string]any{"content": map[string]any{"application/json": map[string]any{
			"schema": killAimObjSchema("idempotency_key")}}}}}}}
	rep, err := ActionImportOpenAPI(doc, map[string]any{"ns": "api"})
	if err != nil || len(rep.Defs) != 1 {
		t.Fatalf("import: %v %v", err, rep)
	}
	if idem, has := rep.Defs[0]["idempotency"]; has {
		t.Fatalf("a body field already named idempotency_key is not the key param: %v", idem)
	}
}

func TestP3xAimOpenAPIBindingOperationIDClipsAt200(t *testing.T) {
	path := strings.Repeat("/a", 150)
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{"operationId": ""}, path), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	if got := n3yOpenAPIBinding(t, rep)["operationId"]; got != ("get_" + path)[:200] {
		t.Fatalf("binding operationId %v", got)
	}
}

func TestP3xAimMCPEmptyAnnotationTitleDoesNotWin(t *testing.T) {
	rep, err := ActionImportMCP([]any{map[string]any{"name": "lookupThing", "title": "Other", "annotations": map[string]any{"title": ""}}}, map[string]any{"ns": "mcp"})
	if err != nil || len(rep.Defs) != 1 || rep.Defs[0]["title"] != "Other" {
		t.Fatalf("an empty annotation title is ignored: %v %v", err, rep)
	}
}

func TestP3xAimMCPBindingToolClipsAt256Bytes(t *testing.T) {
	name := "n" + strings.Repeat("é", 128) // 129 UTF-16 units, 257 bytes
	rep, err := ActionImportMCP([]any{map[string]any{"name": name}}, map[string]any{"ns": "mcp"})
	if err != nil || len(rep.Defs) != 1 {
		t.Fatalf("import: %v %v", err, rep)
	}
	b, _ := rep.Defs[0]["bindings"].(map[string]any)
	m, _ := b["mcp"].(map[string]any)
	if got := m["tool"]; got != "n"+strings.Repeat("é", 127) {
		t.Fatalf("tool %v", got)
	}
}

func TestP3xAimMCPInputSchemaStartsAtDepthZero(t *testing.T) {
	tool := map[string]any{"name": "makeThing", "inputSchema": map[string]any{
		"$ref": "#/$defs/A", "$defs": map[string]any{"A": killAimObjSchema("a")}}}
	rep, err := ActionImportMCP([]any{tool}, map[string]any{"ns": "mcp", "limits": p3xLimit1()})
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "ref_depth"); len(got) != 0 {
		t.Fatalf("one hop is within a depth limit of 1: %v", got)
	}
	if _, has := killAimParams(t, rep)["a"]; !has {
		t.Fatalf("param a missing: %v", rep.Todo)
	}
}

func TestP3xAimJSONSchemaDescriptionClipsAt600(t *testing.T) {
	long := strings.Repeat("d", 700)
	rep, err := ActionImportJSONSchema(map[string]any{"type": "object", "description": long}, map[string]any{"ns": "gq", "verb": "gq.thing.make"})
	if err != nil || len(rep.Defs) != 1 {
		t.Fatalf("import: %v %v", err, rep)
	}
	if got := rep.Defs[0]["description"]; got != long[:600] {
		t.Fatalf("description has %d bytes", len(got.(string)))
	}
}

func TestP3xAimAsyncAPIUnresolvedChannelRefClipsAt120(t *testing.T) {
	ref := "#/channels/" + strings.Repeat("a", 200)
	doc := map[string]any{"asyncapi": "3.0.0", "operations": map[string]any{"o": map[string]any{"action": "send", "channel": map[string]any{"$ref": ref}}}}
	rep, err := ActionImportAsyncAPI(doc, map[string]any{"ns": "ev"})
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "unresolved_ref")
	if len(td) != 1 || td[0].Message != "reference '"+ref[:120]+"' does not resolve locally" {
		t.Fatalf("todo: %v", rep.Todo)
	}
}

func p3xAsyncPayloadObj() map[string]any { return killAimObjSchema("p") }

func p3xAsyncAssertOne(t *testing.T, doc map[string]any, param string) {
	t.Helper()
	rep, err := ActionImportAsyncAPI(doc, map[string]any{"ns": "ev", "limits": p3xLimit1()})
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "ref_depth"); len(got) != 0 {
		t.Fatalf("a two-hop chain fits a depth limit of 1: %v", got)
	}
	if _, has := killAimParams(t, rep)[param]; !has {
		t.Fatalf("param %s missing: %v", param, rep.Todo)
	}
}

func TestP3xAimAsyncAPIChannelParametersRefDepthStartsAtZero(t *testing.T) {
	p3xAsyncAssertOne(t, map[string]any{"asyncapi": "2.0.0",
		"channels": map[string]any{"ch": map[string]any{
			"parameters": map[string]any{"$ref": "#/components/parameters/P1"},
			"publish":    map[string]any{"operationId": "sendIt", "message": map[string]any{"payload": p3xAsyncPayloadObj()}}}},
		"components": map[string]any{"parameters": map[string]any{
			"P1": map[string]any{"$ref": "#/components/parameters/P2"},
			"P2": map[string]any{"id": map[string]any{}}}}}, "id")
}

func TestP3xAimAsyncAPIv3ChannelRefDepthStartsAtZero(t *testing.T) {
	p3xAsyncAssertOne(t, map[string]any{"asyncapi": "3.0.0",
		"operations": map[string]any{"o": map[string]any{"action": "send", "channel": map[string]any{"$ref": "#/components/channels/C1"}}},
		"components": map[string]any{"channels": map[string]any{
			"C1": map[string]any{"$ref": "#/components/channels/C2"},
			"C2": map[string]any{"address": "a/b", "messages": map[string]any{"m": map[string]any{"payload": p3xAsyncPayloadObj()}}}}}}, "p")
}

func TestP3xAimAsyncAPIv2OperationRefDepthStartsAtZero(t *testing.T) {
	p3xAsyncAssertOne(t, map[string]any{"asyncapi": "2.0.0",
		"channels": map[string]any{"ch": map[string]any{"publish": map[string]any{"$ref": "#/components/ops/O1"}}},
		"components": map[string]any{"ops": map[string]any{
			"O1": map[string]any{"$ref": "#/components/ops/O2"},
			"O2": map[string]any{"operationId": "sendIt", "message": map[string]any{"payload": p3xAsyncPayloadObj()}}}}}, "p")
}

func TestP3xAimAsyncAPIv2MessageRefDepthStartsAtZero(t *testing.T) {
	p3xAsyncAssertOne(t, map[string]any{"asyncapi": "2.0.0",
		"channels": map[string]any{"ch": map[string]any{"publish": map[string]any{"operationId": "sendIt",
			"message": map[string]any{"$ref": "#/components/messages/A"}}}},
		"components": map[string]any{"messages": map[string]any{
			"A": map[string]any{"$ref": "#/components/messages/B"},
			"B": map[string]any{"payload": p3xAsyncPayloadObj()}}}}, "p")
}

func TestP3xAimAsyncAPIv2OperationIDNeedsOneCharacter(t *testing.T) {
	mk := func(oid string) map[string]any {
		return map[string]any{"asyncapi": "2.0.0", "channels": map[string]any{"orders": map[string]any{"publish": map[string]any{
			"operationId": oid, "message": map[string]any{"payload": p3xAsyncPayloadObj()}}}}}
	}
	for oid, want := range map[string]string{"x": "ev.x", "": "ev.orders.send"} {
		rep, err := ActionImportAsyncAPI(mk(oid), map[string]any{"ns": "ev"})
		if err != nil || len(rep.Defs) != 1 {
			t.Fatalf("%q import: %v %v", oid, err, rep)
		}
		if got := rep.Defs[0]["verb"]; got != want {
			t.Fatalf("operationId %q: verb %v, want %s", oid, got, want)
		}
	}
}
