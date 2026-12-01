package pca

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func killAimTodos(rep *ActionImportReport, code string) []ActionImportTodo {
	var out []ActionImportTodo
	for _, td := range rep.Todo {
		if td.Code == code {
			out = append(out, td)
		}
	}
	return out
}

func killAimParams(t *testing.T, rep *ActionImportReport) map[string]any {
	t.Helper()
	if len(rep.Defs) != 1 {
		t.Fatalf("want 1 def, got %d (todo %v)", len(rep.Defs), rep.Todo)
	}
	p, _ := rep.Defs[0]["params"].(map[string]any)
	return p
}

func killAimObjSchema(prop string) map[string]any {
	return map[string]any{"type": "object", "properties": map[string]any{prop: map[string]any{"type": "string"}}}
}

func killAimOASPost(content map[string]any) map[string]any {
	return map[string]any{"openapi": "3.0.0", "paths": map[string]any{"/items": map[string]any{"post": map[string]any{
		"operationId": "makeItem", "requestBody": map[string]any{"content": content}}}}}
}

func killAimCoded(t *testing.T, err error, code, msg string) {
	t.Helper()
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != code || ce.Msg != msg {
		t.Fatalf("want %s %q, got %v", code, msg, err)
	}
}

func TestKillAimTruthyNumbers(t *testing.T) {
	if !aimTruthy(float64(5)) || !aimTruthy(json.Number("2")) {
		t.Fatal("a non-zero number is truthy")
	}
	if aimTruthy(float64(0)) || aimTruthy(json.Number("0")) {
		t.Fatal("zero is falsy")
	}
}

func TestKillAimOpenAPIDocumentMustBeAnObject(t *testing.T) {
	_, err := ActionImportOpenAPI([]any{}, map[string]any{"ns": "api"})
	killAimCoded(t, err, "bad_source", "an OpenAPI document must be an object")
}

func TestKillAimOpenAPIUnresolvedPathRefClipsAt120(t *testing.T) {
	ref := "#/" + strings.Repeat("a", 200)
	rep, err := ActionImportOpenAPI(map[string]any{"openapi": "3.0.0", "paths": map[string]any{"/a": map[string]any{"$ref": ref}}}, map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "unresolved_ref")
	if len(td) != 1 || td[0].Message != "reference '"+ref[:120]+"' does not resolve locally" {
		t.Fatalf("todo: %v", rep.Todo)
	}
}

func TestKillAimOpenAPIBodyMediaTypePick(t *testing.T) {
	opts := map[string]any{"ns": "api"}
	// the first listed media type wins; a later one never overrides it
	rep, err := ActionImportOpenAPI(killAimOASPost(map[string]any{
		"application/json":                  map[string]any{"schema": killAimObjSchema("j")},
		"application/x-www-form-urlencoded": map[string]any{"schema": killAimObjSchema("f")},
	}), opts)
	if err != nil {
		t.Fatal(err)
	}
	p := killAimParams(t, rep)
	if _, has := p["j"]; !has || len(p) != 1 {
		t.Fatalf("params: %v", p)
	}
	// a +json type is only a fallback: it never overrides an exact JSON match
	rep, err = ActionImportOpenAPI(killAimOASPost(map[string]any{
		"application/json":       map[string]any{"schema": killAimObjSchema("j")},
		"application/vnd.x+json": map[string]any{"schema": killAimObjSchema("p")},
	}), opts)
	if err != nil {
		t.Fatal(err)
	}
	p = killAimParams(t, rep)
	if _, has := p["j"]; !has || len(p) != 1 {
		t.Fatalf("params: %v", p)
	}
	// with no exact match the +json type is used
	rep, err = ActionImportOpenAPI(killAimOASPost(map[string]any{
		"application/vnd.x+json": map[string]any{"schema": killAimObjSchema("p")},
	}), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := killAimParams(t, rep)["p"]; !has {
		t.Fatalf("the +json fallback was not used: %v", rep.Todo)
	}
}

func TestKillAimOpenAPIBodyTypeTodoOnlyWhenTypesListed(t *testing.T) {
	opts := map[string]any{"ns": "api"}
	rep, err := ActionImportOpenAPI(killAimOASPost(map[string]any{}), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "body_type"); len(got) != 0 {
		t.Fatalf("an empty content map has nothing to report: %v", got)
	}
	rep, err = ActionImportOpenAPI(killAimOASPost(map[string]any{"text/plain": map[string]any{}}), opts)
	if err != nil {
		t.Fatal(err)
	}
	got := killAimTodos(rep, "body_type")
	if len(got) != 1 || got[0].Message != "request body media types (text/plain) are not form or JSON; the body is not declared" {
		t.Fatalf("todo: %v", rep.Todo)
	}
}

func killAimOASGet(op map[string]any, path string) map[string]any {
	if op["operationId"] == nil {
		op["operationId"] = "getThing"
	}
	return map[string]any{"openapi": "3.0.0", "paths": map[string]any{path: map[string]any{"get": op}}}
}

func TestKillAimOpenAPIParamLocationClipsAt12(t *testing.T) {
	loc := "abcdefghijklmnopqrs"
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{"parameters": []any{map[string]any{"name": "n", "in": loc}}}, "/x"), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "param_location")
	if len(td) != 1 || td[0].Message != "abcdefghijkl parameter 'n' is not an action parameter (path, query and body only)" {
		t.Fatalf("todo: %v", rep.Todo)
	}
}

func TestKillAimOpenAPIRequiredScopes(t *testing.T) {
	opts := map[string]any{"ns": "api"}
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{"security": []any{map[string]any{"o": []any{"read"}}}}, "/x"), opts)
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "required_scope")
	if len(td) != 1 || td[0].Message != "requires scope: read" {
		t.Fatalf("one scope must be reported: %v", rep.Todo)
	}
	var scopes []any
	for _, s := range []string{"s01", "s02", "s03", "s04", "s05", "s06", "s07", "s08", "s09", "s10", "s11", "s12", "s13"} {
		scopes = append(scopes, s)
	}
	rep, err = ActionImportOpenAPI(killAimOASGet(map[string]any{"security": []any{map[string]any{"o": scopes}}}, "/x"), opts)
	if err != nil {
		t.Fatal(err)
	}
	td = killAimTodos(rep, "required_scope")
	if len(td) != 1 || td[0].Message != "requires scope: s01, s02, s03, s04, s05, s06, s07, s08, s09, s10, s11, s12" {
		t.Fatalf("only 12 scopes are listed: %v", rep.Todo)
	}
	long := strings.Repeat("q", 70)
	rep, err = ActionImportOpenAPI(killAimOASGet(map[string]any{"security": []any{map[string]any{"o": []any{long}}}}, "/x"), opts)
	if err != nil {
		t.Fatal(err)
	}
	td = killAimTodos(rep, "required_scope")
	if len(td) != 1 || td[0].Message != "requires scope: "+long[:60] {
		t.Fatalf("a scope is clipped at 60: %v", rep.Todo)
	}
}

func TestKillAimOpenAPIExtensionKeyClipsAt60(t *testing.T) {
	key := "x-" + strings.Repeat("e", 68)
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{key: true}, "/x"), map[string]any{"ns": "api"})
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "extension_ignored")
	if len(td) != 1 || td[0].Message != "extension '"+key[:60]+"' is ignored (not allow-listed)" {
		t.Fatalf("todo: %v", rep.Todo)
	}
}

func TestKillAimOpenAPIBindingPathClipsAt240(t *testing.T) {
	path := strings.Repeat("/a", 150)
	rep, err := ActionImportOpenAPI(killAimOASGet(map[string]any{}, path), map[string]any{"ns": "api"})
	if err != nil || len(rep.Defs) != 1 {
		t.Fatalf("import: %v %v", err, rep)
	}
	b, _ := rep.Defs[0]["bindings"].(map[string]any)
	oa, _ := b["openapi"].(map[string]any)
	if got, _ := oa["path"].(string); got != path[:240] {
		t.Fatalf("binding path has %d bytes", len(got))
	}
}

func TestKillAimMCPToolNameLimitAndTitle(t *testing.T) {
	opts := map[string]any{"ns": "mcp"}
	rep, err := ActionImportMCP([]any{map[string]any{"name": strings.Repeat("n", 256)}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "skipped_op"); len(got) != 0 {
		t.Fatalf("a 256-byte name is allowed: %v", got)
	}
	rep, err = ActionImportMCP([]any{map[string]any{"name": strings.Repeat("n", 257)}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "skipped_op"); len(got) != 1 {
		t.Fatalf("a 257-byte name is skipped: %v", rep.Todo)
	}
	rep, err = ActionImportMCP([]any{map[string]any{"name": "lookupThing", "title": "Other", "annotations": map[string]any{"title": "T"}}}, opts)
	if err != nil || len(rep.Defs) != 1 || rep.Defs[0]["title"] != "T" {
		t.Fatalf("a one-byte annotation title wins: %v %v", err, rep)
	}
}

func TestKillAimJSONSchemaVerbValidation(t *testing.T) {
	for _, verb := range []any{nil, 5, "other.a.b", "gq.BAD"} {
		opts := map[string]any{"ns": "gq"}
		if verb != nil {
			opts["verb"] = verb
		}
		_, err := ActionImportJSONSchema(map[string]any{"type": "object"}, opts)
		killAimCoded(t, err, "bad_verb", "verb must be a valid verb in namespace 'gq'")
	}
}

func TestKillAimJSONSchemaRootStartsAtDepthZero(t *testing.T) {
	schema := map[string]any{"$ref": "#/$defs/A", "$defs": map[string]any{"A": killAimObjSchema("a")}}
	rep, err := ActionImportJSONSchema(schema, map[string]any{"ns": "gq", "verb": "gq.thing.make", "limits": map[string]any{"max_ref_depth": json.Number("1")}})
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "ref_depth"); len(got) != 0 {
		t.Fatalf("one reference hop is within a depth limit of 1: %v", got)
	}
	if _, has := killAimParams(t, rep)["a"]; !has {
		t.Fatalf("param a missing: %v", rep.Todo)
	}
}

func TestKillAimAsyncAPISourceCheck(t *testing.T) {
	opts := map[string]any{"ns": "ev"}
	msg := "not an AsyncAPI 2.x or 3.x document (missing 'asyncapi: 2.x|3.x')"
	for _, src := range []any{[]any{}, map[string]any{}, map[string]any{"asyncapi": "1.0"}, map[string]any{"asyncapi": "4.0"},
		map[string]any{"asyncapi": "2x"}, map[string]any{"asyncapi": "3"}, map[string]any{"asyncapi": ""}, map[string]any{"asyncapi": json.Number("2")}} {
		_, err := ActionImportAsyncAPI(src, opts)
		killAimCoded(t, err, "bad_source", msg)
	}
	for _, v := range []string{"2.", "2.0", "3.0.0"} {
		if _, err := ActionImportAsyncAPI(map[string]any{"asyncapi": v}, opts); err != nil {
			t.Fatalf("%q: %v", v, err)
		}
	}
}

func TestKillAimAsyncAPIMessageRefDepthStartsAtZero(t *testing.T) {
	doc := map[string]any{"asyncapi": "2.0.0",
		"channels": map[string]any{"orders": map[string]any{"publish": map[string]any{"operationId": "sendOrder", "message": map[string]any{
			"oneOf": []any{map[string]any{"$ref": "#/components/messages/A"}}}}}},
		"components": map[string]any{"messages": map[string]any{
			"A": map[string]any{"$ref": "#/components/messages/B"},
			"B": map[string]any{"payload": killAimObjSchema("p")}}}}
	rep, err := ActionImportAsyncAPI(doc, map[string]any{"ns": "ev", "limits": map[string]any{"max_ref_depth": json.Number("1")}})
	if err != nil {
		t.Fatal(err)
	}
	if got := killAimTodos(rep, "ref_depth"); len(got) != 0 {
		t.Fatalf("a two-hop message chain fits a depth limit of 1: %v", got)
	}
	if _, has := killAimParams(t, rep)["p"]; !has {
		t.Fatalf("payload param missing: %v", rep.Todo)
	}
}

func TestKillAimAsyncAPIChannelNameClipsAt100(t *testing.T) {
	ch := strings.Repeat("a", 150)
	doc := map[string]any{"asyncapi": "2.0.0", "channels": map[string]any{ch: map[string]any{"publish": map[string]any{
		"message": map[string]any{"payload": map[string]any{"type": "string"}}}}}}
	rep, err := ActionImportAsyncAPI(doc, map[string]any{"ns": "ev"})
	if err != nil {
		t.Fatal(err)
	}
	td := killAimTodos(rep, "payload_shape")
	if len(td) != 1 || td[0].Where != "send "+ch[:100] {
		t.Fatalf("todo: %v", rep.Todo)
	}
}

func TestKillAimAsyncAPIv3ChannelMessagesAndMissingChannel(t *testing.T) {
	doc := map[string]any{"asyncapi": "3.0.0",
		"channels": map[string]any{"ch": map[string]any{"address": "a/b", "messages": map[string]any{"m1": map[string]any{"payload": killAimObjSchema("p")}}}},
		"operations": map[string]any{"publishItem": map[string]any{"action": "send", "channel": map[string]any{"$ref": "#/channels/ch"}}}}
	rep, err := ActionImportAsyncAPI(doc, map[string]any{"ns": "ev"})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := killAimParams(t, rep)["p"]; !has {
		t.Fatalf("the channel's messages must supply the payload: %v", rep.Todo)
	}
	doc["operations"] = map[string]any{"publishItem": map[string]any{"action": "send", "channel": map[string]any{"$ref": "#/channels/missing"}}}
	rep, err = ActionImportAsyncAPI(doc, map[string]any{"ns": "ev"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Defs) != 0 || len(killAimTodos(rep, "unresolved_ref")) != 1 {
		t.Fatalf("an unresolved channel emits nothing: %v %v", rep.Defs, rep.Todo)
	}
}
