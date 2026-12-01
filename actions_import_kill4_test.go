package pca

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func n8yImportLimits(n int) actionImportLimits {
	return aimResolveLimits(map[string]any{"max_bytes": json.Number(strconv.Itoa(n))})
}

func TestN8yImportCheckParsedSizeAccounting(t *testing.T) {
	for _, c := range []struct {
		name string
		v    any
		size int
	}{
		{"null", nil, 4},
		{"bool", true, 4},
		{"empty array", []any{}, 2},
		{"array of one null", []any{nil}, 7},
		{"object member", map[string]any{"ab": nil}, 10},
	} {
		if err := l12bCatch(func() { aimCheckParsed(c.v, n8yImportLimits(c.size)) }); err != nil {
			t.Errorf("%s weighs %d bytes, which fits: %v", c.name, c.size, err)
		}
		err := l12bCatch(func() { aimCheckParsed(c.v, n8yImportLimits(c.size-1)) })
		l12bCoded(t, err, "import_limit", "the source is larger than "+strconv.Itoa(c.size-1)+" bytes")
	}
}

func TestN8yImportBytesSourceAtLimit(t *testing.T) {
	err := l12bCatch(func() {
		aimNewCtx("jsonschema", []byte("abc"), map[string]any{"ns": "api", "limits": map[string]any{"max_bytes": json.Number("3")}})
	})
	if err != nil {
		t.Fatalf("a source of exactly the limit is accepted: %v", err)
	}
}

func TestN8yImportAllowExtensionsNotIterable(t *testing.T) {
	err := l12bCatch(func() { aimNewCtx("jsonschema", map[string]any{}, map[string]any{"ns": "api", "allowExtensions": json.Number("5")}) })
	l12bCoded(t, err, "type_error", "allowExtensions is not iterable")
}

func TestN8yImportLicenceAndTodoClips(t *testing.T) {
	c := aimNewCtx("jsonschema", map[string]any{}, map[string]any{"ns": "api", "licence": strings.Repeat("l", 200)})
	if got := len(c.source.Licence); got != 128 {
		t.Fatalf("licence is %d bytes", got)
	}
	aimAddTodo(c, "w", "c", strings.Repeat("m", 500))
	if got := len(c.todo[0].Message); got != 400 {
		t.Fatalf("message is %d bytes", got)
	}
}

func TestN8yImportDecodeURIComponentEscapeAtEnd(t *testing.T) {
	if got := aimDecodeURIComponent("%41"); got != "A" {
		t.Fatalf("got %q", got)
	}
}

func TestN8yImportStripLoneBoundaries(t *testing.T) {
	for in, want := range map[string]string{
		"a\U00010000":     "a\U00010000",
		"\U0010FFFF":      "\U0010FFFF",
		"a\U0001F600":     "a\U0001F600",
		"x\xed\xbf\xbfy":  "xy",
		"\xed\xa0\x80\U0010FFFF": "\U0010FFFF",
	} {
		if got := aimStripLone(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestN8yImportTokensCombiningRangeEnd(t *testing.T) {
	if got := strings.Join(aimTokensOf("aͯb"), "|"); got != "ab" {
		t.Fatalf("U+036F is a combining mark and is dropped: %q", got)
	}
	if got := strings.Join(aimTokensOf("aͰb"), "|"); got != "a|b" {
		t.Fatalf("U+0370 is not a combining mark, it separates words: %q", got)
	}
}

func TestN8yImportFirstTextEmpty(t *testing.T) {
	if got := aimFirstText(10); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := aimFirstText(10, nil, ""); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestN8yImportVerbOfLengthLimit(t *testing.T) {
	raw := strings.Repeat("a", 32) + "." + strings.Repeat("b", 32) + "." + strings.Repeat("c", 32) + "." + strings.Repeat("d", 27)
	if got := aimVerbOf("n", raw); got != "n."+raw {
		t.Fatalf("a 128 byte verb is kept, got %q", got)
	}
}

func TestN8yImportUniqueVerbExhausted(t *testing.T) {
	c := l12bCtx()
	verb := "api.get"
	c.verbs[verb] = true
	for n := 2; n < 100_000; n++ {
		c.verbs[verb+"_"+strconv.Itoa(n)] = true
	}
	err := l12bCatch(func() { aimUniqueVerb(c, verb, "w") })
	l12bCoded(t, err, "import_limit", "too many operations map to one verb")
}

func TestN8yImportParamSegLimit(t *testing.T) {
	if got := aimParamSeg(strings.Repeat("a", 65)); got != strings.Repeat("a", 64) {
		t.Fatalf("got %d chars", len(got))
	}
}

func n8yNest(key string, depth int) any {
	var inner any = map[string]any{"type": "string"}
	for i := 0; i < depth; i++ {
		inner = map[string]any{key: []any{inner}}
	}
	return inner
}

func TestN8yImportResolveSchemaDepthPerLevel(t *testing.T) {
	for _, key := range []string{"allOf", "anyOf"} {
		c := l12bCtx()
		aimResolveSchema(n8yNest(key, 8), c, aimNewBudget(c), "w", nil, 0)
		if td := l12bTodos(c, "ref_depth"); len(td) != 0 {
			t.Errorf("%s: eight levels fit the default depth: %v", key, c.todo)
		}
		c = l12bCtx()
		aimResolveSchema(n8yNest(key, 9), c, aimNewBudget(c), "w", nil, 0)
		if td := l12bTodos(c, "ref_depth"); len(td) != 1 {
			t.Errorf("%s: nine levels are one too deep: %v", key, c.todo)
		}
	}
}

func n8yLeaf(s map[string]any) (map[string]any, *aimCtx) {
	c := l12bCtx()
	return aimLeafParam(s, true, c, aimNewBudget(c), "w"), c
}

func TestN8yImportLeafShapes(t *testing.T) {
	if p, _ := n8yLeaf(map[string]any{"items": "x"}); p["type"] != "string" {
		t.Fatalf("items that is neither a schema nor a list is not an array: %v", p)
	}
	p, _ := n8yLeaf(map[string]any{"type": "string", "description": strings.Repeat("d", 300)})
	if got, _ := p["description"].(string); len(got) != 280 {
		t.Fatalf("description is %d bytes", len(got))
	}
	role := strings.Repeat("r", 100)
	_, c := n8yLeaf(map[string]any{"type": "string", "x-pca-role": role})
	td := l12bTodos(c, "role_ignored")
	if len(td) != 1 || td[0].Message != "x-pca-role '"+role[:64]+"' is not valid for a string parameter" {
		t.Fatalf("todo: %v", c.todo)
	}
	_, c = n8yLeaf(map[string]any{"type": "string", "enum": []any{json.Number("1")}})
	if td := l12bTodos(c, "enum_dropped"); len(td) != 1 {
		t.Fatalf("a one value enum that is not text is dropped, noted: %v", c.todo)
	}
	p, _ = n8yLeaf(map[string]any{"type": "string", "maxLength": json.Number("1")})
	if p["max_len"] != json.Number("1") {
		t.Fatalf("a max length of 1 is kept: %v", p)
	}
	p, _ = n8yLeaf(map[string]any{"type": "array", "minItems": json.Number("-1")})
	if _, has := p["min_items"]; has {
		t.Fatalf("a negative minimum is ignored: %v", p)
	}
}

func TestN8yImportEmitDefDescriptionAndTraits(t *testing.T) {
	c := l12bCtx()
	def := aimEmitDef(c, aimDraft{name: "makeThing", effects: []string{"update"}, scope: "one", description: strings.Repeat("d", 700),
		traits: []string{"pca.zz", "pca.aa"}, params: map[string]any{}, bindings: map[string]any{}})
	if def == nil {
		t.Fatalf("not emitted: %v", c.todo)
	}
	if got, _ := def["description"].(string); len(got) != 600 {
		t.Fatalf("description is %d bytes", len(got))
	}
	tr, _ := def["traits"].([]any)
	if len(tr) != 2 || tr[0] != "pca.aa" || tr[1] != "pca.zz" {
		t.Fatalf("traits are sorted: %v", def["traits"])
	}
}
