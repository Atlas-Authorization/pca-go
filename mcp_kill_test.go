package pca

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestKillMcpSafeInt(t *testing.T) {
	for _, c := range []struct {
		in any
		ok bool
	}{{9007199254740991.0, true}, {-9007199254740991.0, true}, {9007199254740992.0, false}, {-9007199254740992.0, false}, {0.0, true}, {1.5, false},
		{math.Inf(1), false}, {math.NaN(), false}, {"7", false}} {
		f, ok := mcpSafeInt(c.in)
		if ok != c.ok {
			t.Errorf("mcpSafeInt(%v) ok=%v", c.in, ok)
		}
		if !ok && f != 0 {
			t.Errorf("mcpSafeInt(%v) returned %v on failure", c.in, f)
		}
	}
}

func TestKillMcpUnitsToString(t *testing.T) {
	for _, c := range []struct {
		u    []uint16
		want string
	}{
		{[]uint16{0xD83D, 0xDE00}, "\U0001F600"},
		{[]uint16{0xD800, 0xDC00}, "\U00010000"},
		{[]uint16{0xDBFF, 0xDFFF}, "\U0010FFFF"},
		{[]uint16{0xD800}, "\xed\xa0\x80"},
		{[]uint16{0xDBFF}, "\xed\xaf\xbf"},
		{[]uint16{0xDC00}, "\xed\xb0\x80"},
		{[]uint16{0xDFFF}, "\xed\xbf\xbf"},
		{[]uint16{0xD800, 0xD800}, "\xed\xa0\x80\xed\xa0\x80"},
		{[]uint16{0xD800, 0xE000}, "\xed\xa0\x80\xee\x80\x80"},
		{[]uint16{0xD800, 0x0041}, "\xed\xa0\x80A"},
		{[]uint16{0xDC00, 0xD800}, "\xed\xb0\x80\xed\xa0\x80"},
		{[]uint16{0xD7FF}, "퟿"},
		{[]uint16{0xE000}, ""},
		{[]uint16{0x41, 0xD83D, 0xDE00, 0x42}, "A\U0001F600B"},
	} {
		if got := mcpUnitsToString(c.u); got != c.want {
			t.Errorf("%x: got %q want %q", c.u, got, c.want)
		}
	}
}

func TestKillMcpIterAndSlice(t *testing.T) {
	for _, c := range []struct {
		s    string
		want []any
	}{
		{"a\U0001F600b", []any{"a", "\U0001F600", "b"}},
		{"\xed\xa0\x80\xed\xb0\x80", []any{"\U00010000"}},
		{"\xed\xa0\x80\xed\xa0\x80", []any{"\xed\xa0\x80", "\xed\xa0\x80"}},
		{"\xed\xa0\x80\xee\x80\x80", []any{"\xed\xa0\x80", ""}},
		{"\xed\xaf\xbf\xed\xbf\xbf", []any{"\U0010FFFF"}},
		{"\xed\xa0\x80", []any{"\xed\xa0\x80"}},
		{"퟿\xed\xb0\x80", []any{"퟿", "\xed\xb0\x80"}},
		{"", []any{}},
	} {
		got, err := mcpIter(c.s)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("mcpIter(%q) = %q, %v want %q", c.s, got, err, c.want)
		}
	}
	if _, err := mcpIter(5.0); err == nil {
		t.Error("a number is not iterable")
	}
	if got := mcpSliceUnits("abc", 3); got != "abc" {
		t.Errorf("slice at the length: %q", got)
	}
	if got := mcpSliceUnits("abcd", 3); got != "abc" {
		t.Errorf("slice: %q", got)
	}
	if got := mcpSliceUnits("a\U0001F600", 2); got != "a\xed\xa0\xbd" {
		t.Errorf("slice through a surrogate pair: %q", got)
	}
}

func TestKillMcpLower(t *testing.T) {
	for in, want := range map[string]string{
		"AΣ":            "aς",
		"ΑΣΑ":           "ασα",
		"Σ":             "σ",
		"Σ ":            "σ ",
		"Τ":             "τ",
		"İ":             "i̇",
		"\xed\xa0\x80X": "\xed\xa0\x80x",
		"ABC":           "abc",
	} {
		if got := mcpLower(in); got != want {
			t.Errorf("mcpLower(%q) = %q want %q", in, got, want)
		}
	}
}

func TestKillMcpParseChallengesSeparators(t *testing.T) {
	got := McpParseChallenges("Bearer a=1,b=\"x y\",C=3 , Basic realm=r\tz=9")
	want := []any{
		map[string]any{"scheme": "bearer", "params": map[string]any{"a": "1", "b": "x y", "c": "3"}},
		map[string]any{"scheme": "basic", "params": map[string]any{"realm": "r", "z": "9"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v", got)
	}
	if n := McpParseChallenges(5.0); len(n) != 0 {
		t.Fatalf("non-string header: %v", n)
	}
}

func TestKillMcpNeedFromChallenge(t *testing.T) {
	enc := func(b string) string { return base64.RawURLEncoding.EncodeToString([]byte(b)) }
	hdr := func(v string) string { return `Bearer error="insufficient_scope", pca_need="` + v + `"` }
	if _, code, found := mcpNeedFromChallenge(5.0); found || code != "" {
		t.Errorf("non-string: %q %v", code, found)
	}
	if _, code, found := mcpNeedFromChallenge(`Bearer error="x"`); found || code != "" {
		t.Errorf("no pca_need: %q %v", code, found)
	}
	for name, c := range map[string]struct{ v, want string }{
		"empty":      {"", "bad_base64"},
		"not base64": {"!!!", "bad_base64"},
		"too long":   {strings.Repeat("A", a2aNeedMaxEncoded+1), "too_long"},
		"bad utf8":   {"_w", "bad_utf8"},
		"bad json":   {enc("{"), "bad_json"},
	} {
		need, code, found := mcpNeedFromChallenge(hdr(c.v))
		if !found || code != c.want || need != nil {
			t.Errorf("%s: need=%v code=%q found=%v", name, need, code, found)
		}
		if got := McpPcaNeedProblem(hdr(c.v)); got != c.want {
			t.Errorf("%s: problem %q", name, got)
		}
	}
	exact := strings.Repeat("A", a2aNeedMaxEncoded)
	if _, code, _ := mcpNeedFromChallenge(hdr(exact)); code == "too_long" {
		t.Error("a value of exactly the maximum length is not too long")
	}
	// a leading byte-order mark is dropped before parsing
	if _, code, found := mcpNeedFromChallenge(hdr(enc("\xef\xbb\xbf{}"))); !found || code == "bad_json" || code == "bad_utf8" {
		t.Errorf("BOM: code %q", code)
	}
	if McpPcaNeedProblem(`Bearer error="x"`) != "" {
		t.Error("absent need is not a problem")
	}
}

func TestKillMcpPlanStepUpErrors(t *testing.T) {
	hdr := `Bearer error="insufficient_scope", scope="a"`
	good := func() map[string]any { return map[string]any{"requested": []any{"a"}, "attempts": 0.0} }
	if _, err := McpPlanStepUp(403.0, hdr, "state"); err == nil {
		t.Error("state must be an object")
	}
	st := good()
	st["maxAttempts"] = "many"
	if _, err := McpPlanStepUp(403.0, hdr, st); err == nil {
		t.Error("maxAttempts must be a number")
	}
	st = good()
	st["attempts"] = "none"
	if _, err := McpPlanStepUp(403.0, hdr, st); err == nil {
		t.Error("attempts must be a number")
	}
	st = good()
	st["requested"] = 5.0
	if _, err := McpPlanStepUp(403.0, hdr, st); err == nil || !strings.Contains(err.Error(), "requested") {
		t.Errorf("requested must be iterable: %v", err)
	}
	st = good()
	st["requested"] = []any{"a", 7.0}
	if _, err := McpPlanStepUp(403.0, hdr, st); err == nil {
		t.Error("requested scopes must be strings")
	}
	st = good()
	st["requested"] = []any{"a"}
	got, err := McpPlanStepUp(403.0, `Bearer error="insufficient_scope", scope="a"`, st)
	if err != nil || got["action"] != "give_up" || got["reason"] != "no_new_scope" {
		t.Errorf("an unchanged union gives up: %v %v", got, err)
	}
	if _, err := McpCheckAuthorizationResponseIss("x"); err == nil {
		t.Error("argument must be an object")
	}
}

func TestKillMcpPointerAndNullType(t *testing.T) {
	root := map[string]any{"a": []any{map[string]any{"k": 1.0}, map[string]any{"k": 2.0}}, "m": map[string]any{"x/y": map[string]any{"z": []any{}}, "a~b": map[string]any{}}}
	for ref, want := range map[string]bool{"#/a/0": true, "#/a/1": true, "#/a/2": false, "#/a/01": false, "#/a/x": false, "#/m/x~1y": true, "#/m/a~0b": true,
		"#/m/x~1y/z": true, "#/a/0/k": false, "#/a/0/k/z": false, "#/nope": false, "/a/0": false, "#/m/zz": false} {
		if _, ok := mcpPointer(root, ref); ok != want {
			t.Errorf("mcpPointer(%q) ok=%v want %v", ref, ok, want)
		}
	}
	if v, _ := mcpPointer(root, "#/a/1"); !reflect.DeepEqual(v, map[string]any{"k": 2.0}) {
		t.Errorf("array element: %v", v)
	}
	for _, c := range []struct {
		m    map[string]any
		want bool
	}{{map[string]any{"type": "null"}, true}, {map[string]any{"type": "string"}, false}, {map[string]any{"type": []any{"null", "null"}}, true},
		{map[string]any{"type": []any{"null", "string"}}, false}, {map[string]any{"type": []any{}}, true}, {map[string]any{"type": 5.0}, false}, {map[string]any{}, false}} {
		if got := mcpIsNullType(c.m); got != c.want {
			t.Errorf("mcpIsNullType(%v) = %v", c.m, got)
		}
	}
}

func TestKillMcpFlatten(t *testing.T) {
	flat := func(s any) (map[string]any, *mcpCtx) {
		c := &mcpCtx{root: s, left: mcpMaxRefNodes}
		out, err := mcpFlatten(s, c, "w", 0)
		if err != nil {
			t.Fatal(err)
		}
		return out, c
	}
	got, _ := flat(map[string]any{"allOf": []any{map[string]any{"type": "object", "properties": map[string]any{"a": 1.0}, "required": []any{"a"}},
		map[string]any{"properties": map[string]any{"b": 2.0}, "required": []any{"b"}}}, "description": "d"})
	if want := map[string]any{"type": "object", "properties": map[string]any{"a": 1.0, "b": 2.0}, "required": []any{"a", "b"}, "description": "d"}; !reflect.DeepEqual(got, want) {
		t.Errorf("allOf: %#v", got)
	}
	got, _ = flat(map[string]any{"anyOf": []any{map[string]any{"type": "null"}, map[string]any{"type": "string"}}, "description": "d"})
	if want := map[string]any{"type": "string", "description": "d"}; !reflect.DeepEqual(got, want) {
		t.Errorf("anyOf single: %#v", got)
	}
	got, _ = flat(map[string]any{"oneOf": []any{map[string]any{"const": "a"}, map[string]any{"enum": []any{"b", "c"}}, map[string]any{"enum": []any{"c", "d"}}}})
	if want := map[string]any{"type": "string", "enum": []any{"a", "b", "c", "d"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("union of constants: %#v", got)
	}
	got, c := flat(map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}})
	if len(got) != 0 || len(c.todo) != 1 || !strings.Contains(c.todo[0].(string), "a union of 2 schemas") {
		t.Errorf("unrepresentable union: %#v %v", got, c.todo)
	}
	got, _ = flat(map[string]any{"const": "x"})
	if want := map[string]any{"const": "x", "enum": []any{"x"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("const: %#v", got)
	}
	// the node budget: one note, exactly when it is first exhausted
	c = &mcpCtx{left: 1}
	for i := 0; i < 3; i++ {
		if _, err := mcpFlatten(map[string]any{}, c, "w", 0); err != nil {
			t.Fatal(err)
		}
		if want := map[int]int{0: 0, 1: 1, 2: 1}[i]; len(c.todo) != want {
			t.Fatalf("after call %d: %d notes, want %d", i, len(c.todo), want)
		}
	}
	if s := c.todo[0].(string); !strings.Contains(s, "schema expansion stopped after 20000 nodes") {
		t.Errorf("note %q", s)
	}
	// errors from nested required lists surface
	bad := map[string]any{"allOf": []any{map[string]any{"required": 5.0}}}
	if _, err := mcpFlatten(bad, &mcpCtx{left: 100}, "where", 0); err == nil || !strings.Contains(err.Error(), "where: required:") {
		t.Errorf("allOf required error: %v", err)
	}
	if _, err := mcpFlatten(map[string]any{"allOf": []any{bad}}, &mcpCtx{left: 100}, "where", 0); err == nil {
		t.Error("an error in a nested allOf member must surface")
	}
	if _, err := mcpFlatten(map[string]any{"anyOf": []any{bad}}, &mcpCtx{left: 100}, "where", 0); err == nil {
		t.Error("an error in an anyOf member must surface")
	}
	ref := map[string]any{"$ref": "#/d", "d": bad}
	if _, err := mcpFlatten(ref, &mcpCtx{root: ref, left: 100}, "where", 0); err == nil {
		t.Error("an error behind a $ref must surface")
	}
	if _, err := mcpDecl("n", bad, true, &mcpCtx{left: 100}); err == nil {
		t.Error("mcpDecl surfaces a flatten error")
	}
}

func TestKillMcpSlice1024(t *testing.T) {
	arr := make([]any, 1025)
	if got, _ := mcpSlice1024(arr); len(got.([]any)) != 1024 {
		t.Errorf("array of 1025 sliced to %d", len(got.([]any)))
	}
	if got, _ := mcpSlice1024(arr[:1024]); len(got.([]any)) != 1024 {
		t.Error("array of 1024 unchanged")
	}
	long := strings.Repeat("a", 1025)
	if got, _ := mcpSlice1024(long); len(got.(string)) != 1024 {
		t.Error("string sliced to 1024 units")
	}
	if _, err := mcpSlice1024(5.0); err == nil {
		t.Error("a number has no slice")
	}
}

func killDraftEntry(t *testing.T, tool map[string]any) (map[string]any, map[string]any) {
	t.Helper()
	res, err := McpDraftActionSchema([]any{tool}, map[string]any{"site": "s", "aud": "a", "version": "1"})
	if err != nil {
		t.Fatal(err)
	}
	return res["schema"].(map[string]any)["verbs"].([]any)[0].(map[string]any), res
}

func TestKillMcpDraftParameterShapes(t *testing.T) {
	chain := map[string]any{"d7": map[string]any{"type": "integer"}}
	for i := 0; i < 7; i++ {
		chain["d"+string(rune('0'+i))] = map[string]any{"$ref": "#/$defs/d" + string(rune('0'+i+1))}
	}
	arr := func(items map[string]any, extra map[string]any) map[string]any {
		m := map[string]any{"type": "array", "items": items}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	tool := map[string]any{"name": "t", "inputSchema": map[string]any{"type": "object", "$defs": chain, "properties": map[string]any{
		"deep":                  arr(map[string]any{"$ref": "#/$defs/d0"}, nil),
		"tags":                  arr(map[string]any{"enum": []any{"a", "b"}}, map[string]any{"uniqueItems": true, "minItems": 1.0, "maxItems": 3.0}),
		"list":                  arr(map[string]any{"enum": []any{"a", "b"}}, nil),
		"plain":                 arr(map[string]any{"type": "string"}, map[string]any{"uniqueItems": true}),
		"ints":                  arr(map[string]any{"type": []any{"integer", "null"}}, nil),
		"-x":                    map[string]any{"type": "string"},
		"":                      map[string]any{"type": "string"},
		strings.Repeat("n", 64): map[string]any{"type": "string"},
		strings.Repeat("n", 65): map[string]any{"type": "string"},
		"_ok9":                  map[string]any{"type": "string"},
	}}}
	entry, res := killDraftEntry(t, tool)
	params := entry["params"].(map[string]any)
	p := func(n string) map[string]any {
		m, _ := params["action.params."+n].(map[string]any)
		return m
	}
	if p("deep") == nil || p("deep")["type"] != "array" || p("deep")["items"] != "integer" {
		t.Errorf("a reference chain of exactly the maximum depth resolves: %v", p("deep"))
	}
	if g := p("tags"); g == nil || g["type"] != "set" || !reflect.DeepEqual(g["values"], []any{"a", "b"}) || g["min_items"] != 1.0 || g["max_items"] != 3.0 {
		t.Errorf("tags: %v", g)
	}
	if g := p("list"); g == nil || g["type"] != "array" || g["values"] != nil {
		t.Errorf("list without uniqueItems is a plain array: %v", g)
	}
	if g := p("plain"); g == nil || g["type"] != "array" || g["values"] != nil {
		t.Errorf("unique items without an enum is a plain array: %v", g)
	}
	if g := p("ints"); g == nil || g["items"] != "integer" {
		t.Errorf("ints: %v", g)
	}
	for _, n := range []string{"-x", "", strings.Repeat("n", 65)} {
		if p(n) != nil {
			t.Errorf("name %q must be rejected", n)
		}
	}
	if p(strings.Repeat("n", 64)) == nil || p("_ok9") == nil {
		t.Error("names of up to 64 word characters are kept")
	}
	if n := strings.Count(strings.Join(mcpKillStrs(res["todo"].([]any)), "\n"), "is not a schema name"); n != 3 {
		t.Errorf("%d rejection notes, want 3", n)
	}
}

func mcpKillStrs(l []any) []string {
	out := make([]string, len(l))
	for i, x := range l {
		out[i], _ = x.(string)
	}
	return out
}

func TestKillMcpDraftErrorsAndEmptyTodo(t *testing.T) {
	site := map[string]any{"site": "s"}
	if _, err := McpDraftActionSchema("x", site); err == nil {
		t.Error("tools must be an array")
	}
	if _, err := McpDraftActionSchema([]any{}, "x"); err == nil {
		t.Error("site must be an object")
	}
	if _, err := McpDraftActionSchema([]any{nil}, site); err == nil {
		t.Error("a null tool is refused")
	}
	if _, err := McpDraftActionSchema([]any{map[string]any{"name": "t", "inputSchema": map[string]any{"required": 5.0}}}, site); err == nil || !strings.Contains(err.Error(), "required") {
		t.Errorf("required must be iterable: %v", err)
	}
	res, err := McpDraftActionSchema([]any{map[string]any{"name": "r", "annotations": map[string]any{"readOnlyHint": true}}}, site)
	if err != nil {
		t.Fatal(err)
	}
	if td, ok := res["todo"].([]any); !ok || td == nil || len(td) != 0 {
		t.Errorf("todo must be an empty list, got %#v", res["todo"])
	}
}

func TestKillMcpApplyDecisions(t *testing.T) {
	draft := func() map[string]any {
		return map[string]any{"v": 1.0, "zero": json.Number("-0"), "verbs": []any{
			map[string]any{"verb": "a", "reversibility": "irreversible", "params": map[string]any{"x": map[string]any{"type": "string"}}},
			map[string]any{"verb": "b", "reversibility": "irreversible", "params": map[string]any{"y": map[string]any{"type": "string"}}},
			map[string]any{"verb": "c", "reversibility": "irreversible"},
		}}
	}
	out, err := McpApplySchemaDecisions(draft(), map[string]any{"verbs": map[string]any{"a": map[string]any{"reversibility": "rate_limited"}, "b": map[string]any{"reversibility": "reversible"}}})
	if err != nil {
		t.Fatal(err)
	}
	vs := out["verbs"].([]any)
	if vs[0].(map[string]any)["reversibility"] != "rate_limited" || vs[1].(map[string]any)["reversibility"] != "reversible" {
		t.Errorf("a decision with no params must not stop the later ones: %v", vs)
	}
	if out["zero"] != json.Number("0") {
		t.Errorf("a negative zero is cloned as 0: %#v", out["zero"])
	}
	_, err = McpApplySchemaDecisions(draft(), map[string]any{"verbs": map[string]any{"c": map[string]any{"params": map[string]any{"x": map[string]any{"type": "integer"}}}}})
	if err == nil || !strings.Contains(err.Error(), "the verb has no params") {
		t.Errorf("params on a verb without params: %v", err)
	}
	out, err = McpApplySchemaDecisions(draft(), map[string]any{"verbs": map[string]any{"a": map[string]any{"params": map[string]any{"x": map[string]any{"max_len": 5.0}}}}})
	if err != nil || out["verbs"].([]any)[0].(map[string]any)["params"].(map[string]any)["x"].(map[string]any)["max_len"] != 5.0 {
		t.Errorf("param decision: %v %v", out, err)
	}
	_ = utf8.RuneError
}
