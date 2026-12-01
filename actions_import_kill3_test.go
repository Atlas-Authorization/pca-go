package pca

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func l12bCatch(f func()) (err error) {
	defer aimRecover(&err)
	f()
	return nil
}

func l12bCoded(t *testing.T, err error, code, msg string) {
	t.Helper()
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != code || ce.Msg != msg {
		t.Fatalf("want %s %q, got %v", code, msg, err)
	}
}

func l12bCtx() *aimCtx {
	return aimNewCtx("jsonschema", map[string]any{}, map[string]any{"ns": "api"})
}

func l12bTodos(c *aimCtx, code string) []ActionImportTodo {
	var out []ActionImportTodo
	for _, td := range c.todo {
		if td.Code == code {
			out = append(out, td)
		}
	}
	return out
}

func TestL12bRecoverRepanicsForeignPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != "boom" {
			t.Fatalf("a panic that is not an import failure must propagate, got %v", r)
		}
	}()
	var err error
	func() {
		defer aimRecover(&err)
		panic("boom")
	}()
	t.Fatal("the foreign panic was swallowed")
}

func TestL12bHardLimitsClamp(t *testing.T) {
	big := json.Number("9007199254740991")
	l := aimResolveLimits(map[string]any{"max_bytes": big, "max_ops": big, "max_json_depth": big, "max_nodes": big, "max_ref_nodes": big, "max_ref_depth": big})
	if l.maxBytes != 268435456 || l.maxOps != 50000 || l.maxJSONDepth != 128 || l.maxNodes != 20000000 || l.maxRefNodes != 200000 || l.maxRefDepth != 16 {
		t.Fatalf("limits: %+v", l)
	}
}

func TestL12bTextSourceMustBeText(t *testing.T) {
	err := l12bCatch(func() { aimTextSizeCheck(5, aimDefaultLimits) })
	l12bCoded(t, err, "bad_source", "the source must be text")
}

func TestL12bCheckParsedNumbers(t *testing.T) {
	lim := aimResolveLimits(map[string]any{"max_bytes": json.Number("8")})
	if err := l12bCatch(func() { aimCheckParsed(json.Number("1"), lim) }); err != nil {
		t.Fatalf("a number weighs 8 bytes, which fits a limit of 8: %v", err)
	}
	err := l12bCatch(func() { aimCheckParsed(struct{}{}, aimDefaultLimits) })
	l12bCoded(t, err, "bad_source", "the source holds a struct {}")
	for _, v := range []any{l12bNaN(), l12bInf(1), l12bInf(-1)} {
		err := l12bCatch(func() { aimCheckParsed(v, aimDefaultLimits) })
		l12bCoded(t, err, "bad_source", "the source holds a non-finite number")
	}
}

func l12bNaN() float64 {
	z := 0.0
	return z / z
}

func l12bInf(sign float64) float64 {
	z := 0.0
	return sign / z
}

func TestL12bBytesSourceOverLimit(t *testing.T) {
	_, err := func() (c *aimCtx, err error) {
		defer aimRecover(&err)
		return aimNewCtx("jsonschema", []byte("abcd"), map[string]any{"ns": "api", "limits": map[string]any{"max_bytes": json.Number("3")}}), nil
	}()
	l12bCoded(t, err, "import_limit", "the source is larger than 3 bytes")
}

func TestL12bTodoCapAndSentinel(t *testing.T) {
	c := &aimCtx{}
	for i := 0; i < 5003; i++ {
		aimAddTodo(c, "w", "c", "m")
	}
	if len(c.todo) != 5001 {
		t.Fatalf("want 5001 notes, got %d", len(c.todo))
	}
	if c.todo[4999].Code != "c" {
		t.Fatalf("the 5000th note is a real one: %+v", c.todo[4999])
	}
	if got := c.todo[5000]; got != (ActionImportTodo{"*", "todo_truncated", "further notes omitted"}) {
		t.Fatalf("sentinel: %+v", got)
	}
}

func TestL12bDecodeURIComponentInvalidRunBeforeLiteral(t *testing.T) {
	if got := aimDecodeURIComponent("%FFa"); got != "%FFa" {
		t.Fatalf("a malformed escape run keeps the raw segment, got %q", got)
	}
	if got := aimDecodeURIComponent("%C3%A9a"); got != "éa" {
		t.Fatalf("got %q", got)
	}
}

func TestL12bIsCtrlTable(t *testing.T) {
	yes := []rune{0, 1, 8, 0x0B, 0x0C, 0x0E, 0x1F, 0x7F, 0x9F, 0x2028, 0x2029, 0x202A, 0x202E, 0x2066, 0x2069}
	no := []rune{9, 0x0A, 0x0D, 0x20, 0x7E, 0xA0, 0x2027, 0x202F, 0x2065, 0x206A, 'a'}
	for _, r := range yes {
		if !aimIsCtrl(r) {
			t.Fatalf("%U is a control character", r)
		}
	}
	for _, r := range no {
		if aimIsCtrl(r) {
			t.Fatalf("%U is not a control character", r)
		}
	}
}

func TestL12bStripLone(t *testing.T) {
	in := "a\U0001F600\xed\xb0\x80\U0001F600\xed\xa0\x80"
	if got := aimStripLone(in); got != "a\U0001F600\U0001F600" {
		t.Fatalf("got %q", got)
	}
}

func TestL12bVerbOfSegmentCapAndLength(t *testing.T) {
	if got := aimVerbOf("n", "a.b.c.d.e.f"); got != "n.a.b.d.e.f" {
		t.Fatalf("six segments keep the first two and last three, got %q", got)
	}
	if got := aimVerbOf("n", "a.b.c.d.e"); got != "n.a.b.c.d.e" {
		t.Fatalf("five segments are kept, got %q", got)
	}
	raw := strings.Repeat("a", 32) + "." + strings.Repeat("b", 32) + "." + strings.Repeat("c", 32) + "." + strings.Repeat("d", 28)
	if got := aimVerbOf("n", raw); got != "n.op" {
		t.Fatalf("a 129 byte verb falls back, got %q", got)
	}
}

func TestL12bUniqueVerbTruncatesLastSegment(t *testing.T) {
	c := l12bCtx()
	verb := "api." + strings.Repeat("a", 32)
	c.verbs[verb] = true
	want := "api." + strings.Repeat("a", 30) + "_2"
	if got := aimUniqueVerb(c, verb, "w"); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestL12bResolveSchemaUnresolvedRefClip(t *testing.T) {
	c := l12bCtx()
	ref := "#/" + strings.Repeat("a", 200)
	aimResolveSchema(map[string]any{"$ref": ref}, c, aimNewBudget(c), "w", nil, 0)
	td := l12bTodos(c, "unresolved_ref")
	if len(td) != 1 || td[0].Message != "reference '"+ref[:120]+"' is not a local reference that resolves (declared string; refine or drop)" {
		t.Fatalf("todo: %v", c.todo)
	}
}

func TestL12bResolveSchemaConstUnion(t *testing.T) {
	c := l12bCtx()
	got := aimResolveSchema(map[string]any{"anyOf": []any{map[string]any{"const": "a"}, map[string]any{"const": "b"}}}, c, aimNewBudget(c), "w", nil, 0)
	e, _ := got["enum"].([]any)
	if got["type"] != "string" || len(e) != 2 || e[0] != "a" || e[1] != "b" || len(c.todo) != 0 {
		t.Fatalf("got %v todo %v", got, c.todo)
	}
}

func TestL12bResolveSchemaEmptyUnion(t *testing.T) {
	c := l12bCtx()
	got := aimResolveSchema(map[string]any{"anyOf": []any{map[string]any{"type": "null"}}}, c, aimNewBudget(c), "w", nil, 0)
	if _, has := got["enum"]; has || len(got) != 0 {
		t.Fatalf("an all-null union stays open: %v", got)
	}
	td := l12bTodos(c, "union")
	if len(td) != 1 || td[0].Message != "a union of 0 schemas has no representation (declared string; refine or drop)" {
		t.Fatalf("todo: %v", c.todo)
	}
}

func TestL12bParamSegLongName(t *testing.T) {
	if got := aimParamSeg(strings.Repeat("a", 70)); got != strings.Repeat("a", 64) {
		t.Fatalf("got %d chars", len(got))
	}
	if got := aimParamSeg(strings.Repeat("a", 64)); got != strings.Repeat("a", 64) {
		t.Fatalf("got %d chars", len(got))
	}
}

func TestL12bEnumStrsMaxSize(t *testing.T) {
	mk := func(n int) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = "s" + strconv.Itoa(i)
		}
		return out
	}
	if got := aimEnumStrs(mk(256)); len(got) != 256 {
		t.Fatalf("256 values are allowed, got %d", len(got))
	}
	if got := aimEnumStrs(mk(257)); got != nil {
		t.Fatal("257 values are refused")
	}
}

func TestL12bLeafIntegerExclusiveTrue(t *testing.T) {
	c := l12bCtx()
	p := aimLeafParam(map[string]any{"type": "integer", "minimum": json.Number("5"), "exclusiveMinimum": true, "maximum": json.Number("10"), "exclusiveMaximum": true}, true, c, aimNewBudget(c), "w")
	if p["min"] != json.Number("6") || p["max"] != json.Number("9") {
		t.Fatalf("params: %v", p)
	}
	p = aimLeafParam(map[string]any{"type": "integer", "exclusiveMinimum": true, "exclusiveMaximum": true}, true, c, aimNewBudget(c), "w")
	if _, has := p["min"]; has {
		t.Fatalf("an exclusive flag with no bound sets no min: %v", p)
	}
	if _, has := p["max"]; has {
		t.Fatalf("an exclusive flag with no bound sets no max: %v", p)
	}
}

func TestL12bLeafMaxLengthCeiling(t *testing.T) {
	c := l12bCtx()
	p := aimLeafParam(map[string]any{"type": "string", "maxLength": json.Number("16777216")}, true, c, aimNewBudget(c), "w")
	if p["max_len"] != json.Number("16777216") {
		t.Fatalf("params: %v", p)
	}
	p = aimLeafParam(map[string]any{"type": "string", "maxLength": json.Number("16777217")}, true, c, aimNewBudget(c), "w")
	if _, has := p["max_len"]; has {
		t.Fatalf("params: %v", p)
	}
}

func TestL12bLeafArrayItemsDepthStartsAtZero(t *testing.T) {
	c := l12bCtx()
	c.lim.maxRefDepth = 1
	c.root = map[string]any{"d": map[string]any{"type": "string"}}
	p := aimLeafParam(map[string]any{"type": "array", "items": map[string]any{"$ref": "#/d"}}, true, c, aimNewBudget(c), "w")
	if p["items"] != "string" || len(c.todo) != 0 {
		t.Fatalf("params %v todo %v", p, c.todo)
	}
}

func TestL12bLeafArrayMinItemsZero(t *testing.T) {
	c := l12bCtx()
	p := aimLeafParam(map[string]any{"type": "array", "minItems": json.Number("0"), "maxItems": json.Number("0")}, true, c, aimNewBudget(c), "w")
	if p["min_items"] != json.Number("0") || p["max_items"] != json.Number("0") {
		t.Fatalf("params: %v", p)
	}
}

func TestL12bLeafUnsupportedTypeClip(t *testing.T) {
	c := l12bCtx()
	aimLeafParam(map[string]any{"type": strings.Repeat("x", 50)}, true, c, aimNewBudget(c), "w")
	td := l12bTodos(c, "unsupported_type")
	if len(td) != 1 || td[0].Message != "type '"+strings.Repeat("x", 40)+"' has no representation (declared string; refine or drop)" {
		t.Fatalf("todo: %v", c.todo)
	}
}

func TestL12bFlattenRequiredIgnoresNonStrings(t *testing.T) {
	c := l12bCtx()
	out := map[string]any{}
	aimFlattenObject(map[string]any{"properties": map[string]any{"": map[string]any{"type": "string"}}, "required": []any{json.Number("5")}}, c, aimNewBudget(c), "w", out, nil, true)
	p, _ := out["p"].(map[string]any)
	if p == nil || p["required"] != false {
		t.Fatalf("out: %v", out)
	}
}

func TestL12bFlattenRenamedClip(t *testing.T) {
	c := l12bCtx()
	name := strings.Repeat("a-", 50)
	out := map[string]any{}
	aimFlattenObject(map[string]any{"properties": map[string]any{name: map[string]any{"type": "string"}}}, c, aimNewBudget(c), "w", out, nil, true)
	td := l12bTodos(c, "renamed_param")
	want := "parameter '" + name[:80] + "' is declared as '" + strings.Repeat("a_", 32) + "'"
	if len(td) != 1 || td[0].Message != want {
		t.Fatalf("todo: %v", c.todo)
	}
}

func TestL12bFlattenCollisionKeepsFirstAndContinues(t *testing.T) {
	c := l12bCtx()
	out := map[string]any{}
	aimFlattenObject(map[string]any{"properties": map[string]any{
		"a-b": map[string]any{"type": "string"}, "a_b": map[string]any{"type": "integer"}, "z": map[string]any{"type": "string"},
	}}, c, aimNewBudget(c), "w", out, nil, true)
	ab, _ := out["a_b"].(map[string]any)
	if ab == nil || ab["type"] != "string" {
		t.Fatalf("the first colliding parameter is kept: %v", out)
	}
	if _, has := out["z"]; !has {
		t.Fatalf("a collision does not stop the later parameters: %v", out)
	}
	td := l12bTodos(c, "skipped_param")
	if len(td) != 1 || td[0].Message != "parameter 'a_b' collides with another; kept the first" {
		t.Fatalf("todo: %v", c.todo)
	}
}

func TestL12bPlaceholderObjectDescription(t *testing.T) {
	c := l12bCtx()
	p := aimPlaceholderObject(map[string]any{"description": "x"}, true, c, "w")
	if p["description"] != "x" {
		t.Fatalf("a one character description is kept: %v", p)
	}
	p = aimPlaceholderObject(map[string]any{"description": strings.Repeat("d", 300)}, true, c, "w")
	if got, _ := p["description"].(string); got != strings.Repeat("d", 280) {
		t.Fatalf("description is %d bytes", len(got))
	}
}

func TestL12bEmitDefRederivesInvalidVerb(t *testing.T) {
	c := l12bCtx()
	def := aimEmitDef(c, aimDraft{name: "makeThing", verb: "BAD", effects: []string{"update"}, scope: "one", params: map[string]any{}, bindings: map[string]any{}})
	if def == nil || def["verb"] != "api.thing.make" {
		t.Fatalf("def: %v todo %v", def, c.todo)
	}
}

func TestL12bWithTrait(t *testing.T) {
	in := []string{"a", "b"}
	if got := aimWithTrait(in, "a"); len(got) != 2 {
		t.Fatalf("a present trait is not added again: %v", got)
	}
	if got := aimWithTrait(in, "b"); len(got) != 2 {
		t.Fatalf("a present trait is not added again: %v", got)
	}
	got := aimWithTrait(in, "c")
	if len(got) != 3 || got[2] != "c" || len(in) != 2 {
		t.Fatalf("got %v in %v", got, in)
	}
}
