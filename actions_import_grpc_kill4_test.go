package pca

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestP7xGrpcDecodeUTF8Boundaries(t *testing.T) {
	const fffd = "�"
	for _, c := range []struct {
		in   []byte
		want string
	}{
		{[]byte{0x7F}, "\x7f"},
		{[]byte{0xC2, 0x80}, "\u0080"},
		{[]byte{0xF5, 0x80, 0x80, 0x80}, fffd + fffd + fffd + fffd},
		{[]byte{0xC3, 'A', 0xC2, 0x80}, fffd + "A\u0080"},
		{[]byte{0xC3, 'A', 0xE2, 0x82, 0xAC, 0xF0, 0x90, 0x80, 0x80}, fffd + "A€\U00010000"},
	} {
		if got := aimDecodeUTF8Lossy(c.in); got != c.want {
			t.Errorf("% x: got %q want %q", c.in, got, c.want)
		}
	}
}

func TestP7xGrpcLexIdentifierLettersAndEmptyComment(t *testing.T) {
	for _, s := range []string{"Z", "z", "aZz", "_a.b"} {
		if got := aimProtoLex(s, 10); len(got) != 1 || got[0].t != "id" || got[0].v != s {
			t.Errorf("%q: %v", s, got)
		}
	}
	if got := aimProtoLex("/**/x", 10); len(got) != 1 || got[0].v != "x" {
		t.Errorf("a comment ends at its own terminator: %v", got)
	}
}

func TestP7xGrpcParseExtendNamesATypeAndOneofMustClose(t *testing.T) {
	m := aimParseProto("extend Foo { x } message M {}", 100)
	if _, has := m.messages["M"]; !has {
		t.Fatal("an extend block names its type and is skipped")
	}
	killGrpcParseFails(t, "message M { oneof o {", "bad_source", "proto parse error: unterminated oneof near '<end>'")
	killGrpcParseFails(t, "message R {} service S { rpc A (R) foo (R); }", "bad_source", "proto parse error: expected 'returns' near '('")
}

func p7xGrpcRpc(opts string) aimPMethod {
	m := aimParseProto("message R {} service S { rpc A (R) returns (R) { "+opts+" } }", 1000)
	return m.services[0].methods[0]
}

func TestP7xGrpcHttpOptionBinding(t *testing.T) {
	if me := p7xGrpcRpc(`option (google.api.http) = { "get": "/x" };`); me.http != nil {
		t.Errorf("a quoted verb is no verb: %+v", me.http)
	}
	me := p7xGrpcRpc(`option (google.api.http) = { get: "/a" post: "/b" };`)
	if me.http == nil || me.http.method != "GET" || me.http.path != "/a" {
		t.Errorf("the first binding stays: %+v", me.http)
	}
	if me := p7xGrpcRpc(`option (google.api.http) = { body: "*" };`); me.http != nil {
		t.Errorf("a body alone binds nothing: %+v", me.http)
	}
}

func p7xPbMethod(name string, opts, extra []byte) []byte {
	return killPbLen(2, killPbCat(killPbLen(1, []byte(name)), killPbLen(2, []byte(".M")), killPbLen(3, []byte(".M")), killPbLen(4, opts), extra))
}

func TestP7xGrpcDescriptorSkipsUnknownFields(t *testing.T) {
	// message options: field 1 is not the map-entry flag; an unknown length field before field 7 is skipped
	plain := killPbLen(4, killPbCat(killPbLen(1, []byte("A")), killPbLen(7, killPbInt(1, 1))))
	entry := killPbLen(4, killPbCat(killPbLen(1, []byte("B")), killPbLen(7, killPbCat(killPbLen(1, []byte("a")), killPbInt(7, 1)))))
	m := aimParseDescriptorSet(killPbFileSet(killPbCat(killPbLen(3, []byte("dep")), plain, entry)))
	if m.messages["A"] == nil || m.messages["A"].mapEntry {
		t.Fatalf("only option 7 is the map-entry flag: %+v", m.messages["A"])
	}
	if m.messages["B"] == nil || !m.messages["B"].mapEntry {
		t.Fatalf("an unknown option field is skipped before the flag: %+v", m.messages["B"])
	}
	// a top-level field that is not a file is skipped
	m = aimParseDescriptorSet(killPbCat(killPbLen(2, []byte("zz")), killPbFileSet(plain)))
	if m.messages["A"] == nil {
		t.Fatalf("a top-level field other than 1 is skipped: %+v", m.messages)
	}
}

func TestP7xGrpcDescriptorMethodFieldsAndHttpRule(t *testing.T) {
	rule := killPbCat(killPbLen(1, []byte("sel")), killPbLen(2, []byte("/p")))
	svc := killPbLen(6, killPbCat(killPbLen(1, []byte("S")),
		p7xPbMethod("A", killPbLen(72295728, rule), killPbInt(9, 1)),
		p7xPbMethod("B", nil, killPbInt(5, 1))))
	m := aimParseDescriptorSet(killPbFileSet(svc))
	if len(m.services) != 1 || len(m.services[0].methods) != 2 {
		t.Fatalf("%+v", m.services)
	}
	a, b := m.services[0].methods[0], m.services[0].methods[1]
	if a.ss || a.cs {
		t.Errorf("only field 5 and 6 are the streaming flags: %+v", a)
	}
	if a.http == nil || a.http.path != "/p" || a.http.hasBody {
		t.Errorf("a selector is not a body: %+v", a.http)
	}
	if !b.cs || b.ss {
		t.Errorf("client streaming only: %+v", b)
	}
}

func TestP7xGrpcResolveNameUnknownIsEmpty(t *testing.T) {
	m := aimParseProto("message M {}", 10)
	if n, ok := aimProtoResolveName(m, "X", "p"); n != "" || ok {
		t.Errorf("unknown: %q %v", n, ok)
	}
	if n, ok := aimProtoResolveName(m, "M", ""); n != "M" || !ok {
		t.Errorf("known: %q %v", n, ok)
	}
}

func TestP7xGrpcImportClipsHttpPath(t *testing.T) {
	path := "/" + strings.Repeat("p", 259)
	rep := killGrpcImport(t, `message R {} service S { rpc A (R) returns (R) { option (google.api.http) = { get: "`+path+`" }; } }`)
	if len(rep.Defs) != 1 {
		t.Fatalf("defs: %v %v", rep.Defs, rep.Todo)
	}
	b, _ := rep.Defs[0]["bindings"].(map[string]any)
	h, _ := b["http"].(map[string]any)
	if h["path"] != path[:250] {
		t.Fatalf("%v", h["path"])
	}
}

func TestP7xGrpcImportStopsAtTheReferenceDepth(t *testing.T) {
	src := "message D { string s = 1; } message C { D d = 1; } message B { C c = 1; } message A { B b = 1; } message R { A a = 1; } service S { rpc X (R) returns (R); }"
	rep, err := ActionImportGRPC(src, map[string]any{"ns": "g", "limits": map[string]any{"max_ref_depth": json.Number("1")}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, td := range rep.Todo {
		if td.Code == "ref_budget" && td.Message == "message expansion stopped at the bound (declared string; refine or drop)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("todo: %v", rep.Todo)
	}
}
