package pca

import (
	"strings"
	"testing"
)

func TestN4vGrpcLexEscapesAndEmptyComment(t *testing.T) {
	src := "\"a\\\"b\" 'c\\'d' \"\\é\" \"x\\\\y\" /**/ z"
	got := aimProtoLex(src, 20)
	want := []string{"a\"b", "c'd", "é", "x\\y", "z"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i].v != want[i] {
			t.Fatalf("token %d: %q want %q", i, got[i].v, want[i])
		}
	}
	ce := killGrpcFail(t, func() { aimProtoLex("\"abc\\", 10) })
	if ce == nil || ce.Msg != "unterminated string in proto source" {
		t.Fatalf("%v", ce)
	}
}

func TestN4vGrpcParseStrayAndUnterminated(t *testing.T) {
	m := aimParseProto("message M {};", 100)
	if _, has := m.messages["M"]; !has {
		t.Fatal("a semicolon after the last statement is fine")
	}
	m = aimParseProto("message R {} service S { ; rpc A (R) returns (R); }", 100)
	if len(m.services) != 1 || len(m.services[0].methods) != 1 {
		t.Fatalf("%+v", m.services)
	}
	killGrpcParseFails(t, "enum E { A;", "bad_source", "proto parse error: unterminated enum near '<end>'")
	killGrpcParseFails(t, "service S {", "bad_source", "proto parse error: unterminated service near '<end>'")
}

func TestN4vGrpcFieldBehaviorStopsAtTheComma(t *testing.T) {
	m := aimParseProto("message M { string a = 1 [(google.api.field_behavior) = REQUIRED, FOO = BAR]; }", 100)
	if got := m.messages["M"].fields[0].behavior; strings.Join(got, ",") != "REQUIRED" {
		t.Fatalf("%v", got)
	}
}

func TestN4vGrpcHttpPathNeedsAString(t *testing.T) {
	m := aimParseProto("message R {} service S { rpc A (R) returns (R) { option (google.api.http) = { get: FOO }; } }", 100)
	me := m.services[0].methods[0]
	if me.http == nil || me.http.method != "GET" || me.http.path != "" {
		t.Fatalf("%+v", me.http)
	}
}

func TestN4vGrpcVarintOfTenBytes(t *testing.T) {
	ten := []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01}
	r := &aimPbReader{b: ten, end: len(ten)}
	if got := r.varint(); got != 1.8446744073709552e19 || r.p != 10 {
		t.Fatalf("%v at %d", got, r.p)
	}
}

func TestN4vGrpcDescriptorSkipsWhatItDoesNotRead(t *testing.T) {
	// a field with a number of 1 and a json_name whose bytes read like a field_behavior option: neither may change the field
	field := killPbLen(2, killPbCat(killPbLen(1, []byte("a")), killPbInt(3, 1), killPbInt(5, 9), killPbLen(10, killPbInt(1052, 1))))
	// a oneof declaration whose bytes read like a map-entry flag
	oneof := killPbLen(8, killPbInt(7, 1))
	m := aimParseDescriptorSet(killPbFileSet(killPbLen(4, killPbCat(killPbLen(1, []byte("M")), field, oneof))))
	msg := m.messages["M"]
	if msg == nil || len(msg.fields) != 1 {
		t.Fatalf("%+v", msg)
	}
	if f := msg.fields[0]; f.optional || len(f.behavior) != 0 || f.typ != "string" {
		t.Fatalf("%+v", f)
	}
	if msg.mapEntry {
		t.Fatal("only message option 7 is the map-entry flag")
	}
}

func TestN4vGrpcDescriptorMethodOptions(t *testing.T) {
	rule := killPbCat(killPbLen(1, []byte("sel")), killPbLen(2, []byte("/p")))
	method := func(name string, opts []byte) []byte {
		return killPbLen(2, killPbCat(killPbLen(1, []byte(name)), killPbLen(2, []byte(".M")), killPbLen(3, []byte(".M")), killPbLen(4, opts)))
	}
	svc := killPbLen(6, killPbCat(killPbLen(1, []byte("S")),
		method("A", killPbInt(33, 1)),
		method("B", killPbLen(72295728, rule))))
	m := aimParseDescriptorSet(killPbFileSet(svc))
	if len(m.services) != 1 || len(m.services[0].methods) != 2 {
		t.Fatalf("%+v", m.services)
	}
	a, b := m.services[0].methods[0], m.services[0].methods[1]
	if a.hasIdem {
		t.Fatalf("only option 34 is the idempotency level: %+v", a)
	}
	if b.http == nil || b.http.method != "GET" || b.http.path != "/p" {
		t.Fatalf("an unrelated http rule field is skipped: %+v", b.http)
	}
}

func TestN4vGrpcNamesWithoutAScopeDoNotResolveThroughALeadingDot(t *testing.T) {
	rep := killGrpcImport(t, "message .X { string a = 1; } service S { rpc A (X) returns (X); }")
	found := false
	for _, td := range rep.Todo {
		if td.Code == "unknown_type" && td.Message == "request type 'X' is not defined in the source (no parameters)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("todo: %v defs: %v", rep.Todo, rep.Defs)
	}
}

func TestN4vGrpcClipsLongNames(t *testing.T) {
	long := strings.Repeat("c", 90)
	rep := killGrpcImport(t, "message "+long+" { "+long+" f = 1; } service S { rpc A ("+long+") returns ("+long+"); }")
	found := false
	for _, td := range rep.Todo {
		if td.Code == "cyclic_ref" && td.Message == "message '"+long[:80]+"' is recursive (declared string; refine or drop)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("todo: %v", rep.Todo)
	}
	svc, meth := strings.Repeat("s", 260), strings.Repeat("m", 260)
	rep = killGrpcImport(t, "message M {} service "+svc+" { rpc "+meth+" (M) returns (M); }")
	if len(rep.Defs) != 1 {
		t.Fatalf("defs: %v %v", rep.Defs, rep.Todo)
	}
	b, _ := rep.Defs[0]["bindings"].(map[string]any)
	g, _ := b["grpc"].(map[string]any)
	if g["service"] != svc[:250] || g["method"] != meth[:250] {
		t.Fatalf("%v", g)
	}
}
