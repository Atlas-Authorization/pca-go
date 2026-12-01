package pca

import "testing"

func TestK1xGrpcUnterminatedMessage(t *testing.T) {
	killGrpcParseFails(t, "message M {", "bad_source", "proto parse error: unterminated message near '<end>'")
}

// An extend block inside a message is skipped whole: its fields are not the message's.
func TestK1xGrpcExtendInsideAMessage(t *testing.T) {
	m := aimParseProto("message M { extend Foo { optional string x = 1; } string a = 2; }", 1000)
	f := m.messages["M"].fields
	if len(f) != 1 || f[0].name != "a" {
		t.Fatalf("%+v", f)
	}
}

// Idempotency is natural for GET, PUT and DELETE and for the idempotent levels; a bare POST or PATCH is not.
func TestK1xGrpcNaturalIdempotency(t *testing.T) {
	mode := func(opts string) any {
		rep := killGrpcImport(t, "message R {} service S { rpc A (R) returns (R) { "+opts+" } }")
		if len(rep.Defs) != 1 {
			t.Fatalf("defs: %v %v", rep.Defs, rep.Todo)
		}
		m, _ := rep.Defs[0]["idempotency"].(map[string]any)
		return m["mode"]
	}
	for _, c := range []struct {
		opts string
		want any
	}{
		{`option (google.api.http) = { get: "/x" };`, "natural"},
		{`option (google.api.http) = { put: "/x" };`, "natural"},
		{`option (google.api.http) = { delete: "/x" };`, "natural"},
		{`option (google.api.http) = { post: "/x" };`, nil},
		{`option (google.api.http) = { patch: "/x" };`, nil},
		{`option idempotency_level = IDEMPOTENT;`, "natural"},
		{`option idempotency_level = NO_SIDE_EFFECTS;`, "natural"},
		{`option (google.api.http) = { post: "/x" }; option idempotency_level = IDEMPOTENT;`, "natural"},
		{``, nil},
	} {
		if got := mode(c.opts); got != c.want {
			t.Errorf("%q: %v want %v", c.opts, got, c.want)
		}
	}
}

// A continuation byte above 0xBF ends the sequence: the lead is a replacement character and the byte is read again.
func TestK1xGrpcDecodeUTF8ContinuationUpperBound(t *testing.T) {
	const fffd = "�"
	for _, c := range []struct {
		in   []byte
		want string
	}{
		{[]byte{0xC3, 0xC0}, fffd + fffd},
		{[]byte{0xE2, 0x82, 0xC0}, fffd + fffd},
		{[]byte{0xE2, 0xC0}, fffd + fffd},
		{[]byte{0xF1, 0x80, 0x80, 0xC0}, fffd + fffd},
		{[]byte{0xC3, 0xBF}, "ÿ"},
	} {
		if got := aimDecodeUTF8Lossy(c.in); got != c.want {
			t.Errorf("% x: got %q want %q", c.in, got, c.want)
		}
	}
}
