package pca

import (
	"fmt"
	"strings"
	"testing"
)

func killGrpcFail(t *testing.T, f func()) (ce *CodedError) {
	t.Helper()
	defer func() {
		r := recover()
		th, ok := r.(aimThrow)
		if !ok {
			t.Fatalf("expected an import failure, got %v", r)
		}
		ce, _ = th.err.(*CodedError)
	}()
	f()
	return nil
}

func killGrpcParseFails(t *testing.T, src, code, msg string) {
	t.Helper()
	ce := killGrpcFail(t, func() { aimParseProto(src, 10_000) })
	if ce == nil || ce.Code != code || ce.Msg != msg {
		t.Fatalf("want %s %q, got %v", code, msg, ce)
	}
}

func killGrpcImport(t *testing.T, src any) *ActionImportReport {
	t.Helper()
	rep, err := ActionImportGRPC(src, map[string]any{"ns": "g"})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	return rep
}

func TestKillGrpcLexTokenLimit(t *testing.T) {
	if got := aimProtoLex("a b", 2); len(got) != 2 {
		t.Fatalf("two tokens fit a limit of 2: %v", got)
	}
	ce := killGrpcFail(t, func() { aimProtoLex("a b c", 2) })
	if ce == nil || ce.Code != "import_limit" || ce.Msg != "the proto source has too many tokens" {
		t.Fatalf("got %v", ce)
	}
}

func TestKillGrpcLexCommentsStringsNumbers(t *testing.T) {
	if got := aimProtoLex("/*/ x */ y", 10); len(got) != 1 || got[0].v != "y" {
		t.Fatalf("a comment opened by /*/ runs to the first */ after it: %v", got)
	}
	ce := killGrpcFail(t, func() { aimProtoLex("\"a\nb\"", 10) })
	if ce == nil || ce.Msg != "unterminated string in proto source" {
		t.Fatalf("a newline ends a string: %v", ce)
	}
	for _, s := range []string{"1A", "1a", "1Z", "1z", "0xA"} {
		if got := aimProtoLex(s, 10); len(got) != 1 || got[0].t != "num" || got[0].v != s {
			t.Fatalf("%s: %v", s, got)
		}
	}
}

func TestKillGrpcParseErrorShowsTokenClippedAt30(t *testing.T) {
	killGrpcParseFails(t, `package "`+strings.Repeat("b", 40)+`";`, "bad_source",
		"proto parse error: expected an identifier near '"+strings.Repeat("b", 30)+"'")
	killGrpcParseFails(t, "service S { rpc A (X) foo (Y); }", "bad_source", "proto parse error: expected 'returns' near '('")
	killGrpcParseFails(t, "message M { oneof o {", "bad_source", "proto parse error: unterminated oneof near '<end>'")
}

func TestKillGrpcParseStructures(t *testing.T) {
	m := aimParseProto("enum E { A; } enum E { B; } message M { ; string a = 1; }", 1000)
	if len(m.enumOrder) != 1 || len(m.messages["M"].fields) != 1 {
		t.Fatalf("enums %v, fields %v", m.enumOrder, m.messages["M"])
	}
	m = aimParseProto("extend Foo { a { b } c } message M {}", 1000)
	if _, has := m.messages["M"]; !has {
		t.Fatal("nested braces in an extend block must balance")
	}
	nest := func(n int) string {
		return strings.Repeat("message M { ", n) + strings.Repeat("}", n)
	}
	aimParseProto(nest(33), 10_000) // depths 0..32 are allowed
	killGrpcParseFails(t, nest(34), "import_limit", "proto message nesting is too deep")
}

func TestKillGrpcParseRpcOptions(t *testing.T) {
	svc := func(opts string) aimPMethod {
		m := aimParseProto("message R {} service S { rpc A (R) returns (R) { "+opts+" } }", 1000)
		return m.services[0].methods[0]
	}
	me := svc(`option (google.api.http) = { get: "/v1/x" body: "*" };`)
	if me.http == nil || me.http.method != "GET" || me.http.path != "/v1/x" || !me.http.hasBody || me.http.body != "*" {
		t.Fatalf("http: %+v", me.http)
	}
	if me := svc(`option (foo.bar) = { get: "/x" };`); me.http != nil {
		t.Fatalf("only an http option binds a path: %+v", me.http)
	}
	if me := svc(`option (google.api.http) = { additional_bindings { get: "/y" } };`); me.http != nil {
		t.Fatalf("only the top level of the http option binds a path: %+v", me.http)
	}
}

func TestKillGrpcImportEffectsAndOrder(t *testing.T) {
	effects := func(opts string) string {
		rep := killGrpcImport(t, "message R {} service S { rpc A (R) returns (R) { "+opts+" } }")
		if len(rep.Defs) != 1 {
			t.Fatalf("defs: %v %v", rep.Defs, rep.Todo)
		}
		return fmt.Sprint(rep.Defs[0]["effects"])
	}
	if got := effects(`option idempotency_level = NO_SIDE_EFFECTS;`); got != "[read]" {
		t.Fatalf("no side effects reads: %s", got)
	}
	if got := effects(`option (google.api.http) = { put: "/v1/x" }; option idempotency_level = NO_SIDE_EFFECTS;`); got != "[update]" {
		t.Fatalf("an http PUT updates: %s", got)
	}
	if got := effects(`option (google.api.http) = { patch: "/v1/x" }; option idempotency_level = NO_SIDE_EFFECTS;`); got != "[update]" {
		t.Fatalf("an http PATCH updates: %s", got)
	}
	rep := killGrpcImport(t, "message R {} service S { rpc A (R) returns (R); } service S { rpc B (R) returns (R); }")
	if len(rep.Defs) != 2 {
		t.Fatalf("defs: %v %v", rep.Defs, rep.Todo)
	}
	b, _ := rep.Defs[0]["bindings"].(map[string]any)
	g, _ := b["grpc"].(map[string]any)
	if g["method"] != "A" {
		t.Fatalf("equal service names keep their source order: %v", g)
	}
}

func TestKillGrpcImportClipsTypeNames(t *testing.T) {
	long := strings.Repeat("u", 70)
	rep := killGrpcImport(t, "service S { rpc A ("+long+") returns ("+long+"); }")
	found := false
	for _, td := range rep.Todo {
		if td.Code == "unknown_type" && td.Message == "request type '"+long[:60]+"' is not defined in the source (no parameters)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("todo: %v", rep.Todo)
	}
	rep = killGrpcImport(t, "message M { "+long+" f = 1; } service S { rpc A (M) returns (M); }")
	found = false
	for _, td := range rep.Todo {
		if td.Code == "unknown_type" && td.Message == "type '"+long[:60]+"' is not defined in the proto source (declared string)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("todo: %v", rep.Todo)
	}
}

func TestKillGrpcImportTokenCeiling(t *testing.T) {
	if _, err := ActionImportGRPC(strings.Repeat(";", 2_000_000), map[string]any{"ns": "g"}); err != nil {
		t.Fatalf("2,000,000 tokens are allowed: %v", err)
	}
	_, err := ActionImportGRPC(strings.Repeat(";", 2_000_001), map[string]any{"ns": "g"})
	killAimCoded(t, err, "import_limit", "the proto source has too many tokens")
}

func TestKillGrpcVarint(t *testing.T) {
	r := &aimPbReader{b: []byte{0xAC, 0x02}, end: 2}
	if got := r.varint(); got != 300 {
		t.Fatalf("got %v", got)
	}
	over := append(make([]byte, 0, 12), []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01}...)
	ce := killGrpcFail(t, func() { (&aimPbReader{b: over, end: len(over)}).varint() })
	if ce == nil || ce.Msg != "overlong varint in descriptor" {
		t.Fatalf("got %v", ce)
	}
}

func TestKillGrpcDecodeUTF8Lossy(t *testing.T) {
	const fffd = "�"
	for _, c := range []struct {
		in   []byte
		want string
	}{
		{[]byte{0xEF, 0xBB, 0xBF, 'a'}, "a"},
		{[]byte{0xEF, 0xBB}, fffd},
		{[]byte{0x80}, fffd},
		{[]byte{0xC1, 0x80}, fffd + fffd},
		{[]byte{0xC3, 0xA9}, "é"},
		{[]byte{0xC3, 0xA9, 'a'}, "éa"},
		{[]byte{0xC3, 0xA9, 0xC3, 0xA9}, "éé"},
		{[]byte{0xE0, 0xA0, 0x80}, "ࠀ"},
		{[]byte{0xE0, 0x80, 0x80}, fffd + fffd + fffd},
		{[]byte{0xE2, 0x82, 0xAC}, "€"},
		{[]byte{0xE2, 0x82, 0x80}, "₀"},
		{[]byte{0xED, 0x9F, 0xBF}, "퟿"},
		{[]byte{0xED, 0xA0, 0x80}, fffd + fffd + fffd},
		{[]byte{0xEE, 0x80, 0x80}, ""},
		{[]byte{0xF0, 0x90, 0x80, 0x80}, "\U00010000"},
		{[]byte{0xF0, 0x80, 0x80, 0x80}, fffd + fffd + fffd + fffd},
		{[]byte{0xF1, 0x80, 0x80, 0x80}, "\U00040000"},
		{[]byte{0xF4, 0x8F, 0xBF, 0xBF}, "\U0010FFFF"},
		{[]byte{0xF4, 0x90, 0x80, 0x80}, fffd + fffd + fffd + fffd},
		{[]byte{0xC3}, fffd},
	} {
		if got := aimDecodeUTF8Lossy(c.in); got != c.want {
			t.Fatalf("% x: got %q want %q", c.in, got, c.want)
		}
	}
}

func killPbVar(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

func killPbLen(f int, payload []byte) []byte {
	return append(append(killPbVar(uint64(f<<3|2)), killPbVar(uint64(len(payload)))...), payload...)
}

func killPbInt(f int, v uint64) []byte { return append(killPbVar(uint64(f<<3)), killPbVar(v)...) }

func killPbCat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func killPbFileSet(fileBody []byte) []byte { return killPbLen(1, fileBody) }

func TestKillGrpcDescriptorFieldTypesNestedAndEnums(t *testing.T) {
	var fields [][]byte
	for _, typ := range []uint64{12, 13, 15, 18} {
		fields = append(fields, killPbLen(2, killPbCat(killPbLen(1, []byte(fmt.Sprintf("f%d", typ))), killPbInt(5, typ))))
	}
	nested := killPbLen(3, killPbLen(1, []byte("N")))
	nestedEnum := killPbLen(4, killPbLen(1, []byte("E")))
	msg := killPbLen(4, killPbCat(killPbLen(1, []byte("M")), killPbCat(fields...), nested, nestedEnum))
	m := aimParseDescriptorSet(killPbFileSet(killPbCat(killPbLen(2, []byte("p")), msg)))
	got := m.messages["p.M"]
	if got == nil || len(got.fields) != 4 {
		t.Fatalf("message: %+v", got)
	}
	for i, want := range []string{"bytes", "uint32", "sfixed32", "sint64"} {
		if got.fields[i].typ != want {
			t.Fatalf("field %d: %q want %q", i, got.fields[i].typ, want)
		}
	}
	if m.messages["p.M.N"] == nil {
		t.Fatal("a nested message must be read")
	}
	if m.enums["p.M.E"] == nil {
		t.Fatal("a nested enum must be read")
	}
}

func TestKillGrpcDescriptorEnumValuesAndDepth(t *testing.T) {
	val := killPbLen(2, killPbCat(killPbLen(1, []byte("A")), killPbInt(2, 1), killPbLen(3, []byte("zz"))))
	m := aimParseDescriptorSet(killPbFileSet(killPbLen(5, killPbCat(killPbLen(1, []byte("E")), val))))
	if e := m.enums["E"]; e == nil || fmt.Sprint(e.values) != "[A]" {
		t.Fatalf("enum: %+v", e)
	}
	var chain func(n int) []byte
	chain = func(n int) []byte {
		if n == 1 {
			return killPbLen(1, []byte("M"))
		}
		return killPbCat(killPbLen(1, []byte("M")), killPbLen(3, chain(n-1)))
	}
	aimParseDescriptorSet(killPbFileSet(killPbLen(4, chain(33)))) // depths 0..32 are allowed
	ce := killGrpcFail(t, func() { aimParseDescriptorSet(killPbFileSet(killPbLen(4, chain(34)))) })
	if ce == nil || ce.Code != "import_limit" || ce.Msg != "descriptor message nesting is too deep" {
		t.Fatalf("got %v", ce)
	}
}

func TestKillGrpcImportFlattensMessageFields(t *testing.T) {
	rep := killGrpcImport(t, "message Inner { string x = 1; } message M { Inner i = 1; } service S { rpc A (M) returns (M); }")
	if len(rep.Defs) != 1 {
		t.Fatalf("defs: %v %v", rep.Defs, rep.Todo)
	}
	p, _ := rep.Defs[0]["params"].(map[string]any)
	if _, has := p["i.x"]; !has || len(p) != 1 {
		t.Fatalf("a message-typed field flattens into dotted parameters: %v", p)
	}
}
