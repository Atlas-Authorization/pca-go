package pca

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func TestSiemKillFinite(t *testing.T) {
	for _, v := range []any{math.NaN(), math.Inf(1), math.Inf(-1), "1", nil, true} {
		if _, ok := siemFinite(v); ok {
			t.Fatalf("%v accepted", v)
		}
	}
	if f, ok := siemFinite(json.Number("2.5")); !ok || f != 2.5 {
		t.Fatal("2.5")
	}
	if siemNumStr(math.Copysign(0, -1)) != "0" || siemNumStr(1.5) != "1.5" {
		t.Fatal("siemNumStr")
	}
}

func TestSiemKillFromUnitsAndSlice(t *testing.T) {
	cases := []struct {
		u    []uint16
		want string
	}{
		{[]uint16{0xD83D, 0xDE00}, "\U0001F600"},
		{[]uint16{0xD800, 0xDC00}, "\U00010000"},
		{[]uint16{0xD800, 0xDFFF}, string(rune(0x103FF))},
		{[]uint16{0xDBFF, 0xDFFF}, "\U0010FFFF"},
		{[]uint16{0xD83D, 0x41}, "\xed\xa0\xbdA"},
		{[]uint16{0xD83D}, "\xed\xa0\xbd"},
		{[]uint16{0xDC00}, "\xed\xb0\x80"},
		{[]uint16{0xDFFF}, "\xed\xbf\xbf"},
		{[]uint16{0xDC00, 0xDC00}, "\xed\xb0\x80\xed\xb0\x80"},
		{[]uint16{0xD800, 0xE000}, "\xed\xa0\x80"},
		{[]uint16{0xD7FF, 0xE000}, "퟿"},
		{[]uint16{0xD83D, 0xD83D}, "\xed\xa0\xbd\xed\xa0\xbd"},
		{nil, ""},
	}
	for _, c := range cases {
		if got := siemFromUnits(c.u); got != c.want {
			t.Fatalf("% x: % x want % x", c.u, got, c.want)
		}
	}
	for s, want := range map[string]string{"abc": "ab", "a\U0001F600b": "a\xed\xa0\xbd"} {
		if got := siemSlice(s, 2); got != want {
			t.Fatalf("slice %q: %q want %q", s, got, want)
		}
	}
	if siemSlice("abc", 3) != "abc" || siemSlice("abc", 9) != "abc" || siemSlice("abc", 0) != "" {
		t.Fatal("slice bounds")
	}
	if siemShortKey("", true) != "(none)" || siemShortKey("abc", false) != "(none)" || siemShortKey("0123456789abc", true) != "0123456789abc" ||
		siemShortKey("0123456789abcd", true) != "0123456789ab…" {
		t.Fatal("siemShortKey")
	}
}

func TestSiemKillEntries(t *testing.T) {
	if e := siemEntries(map[string]any{"b": 1.0, "a": 2.0}); len(e) != 2 {
		t.Fatalf("%v", e)
	}
	e := siemEntries([]any{"x", "y"})
	if len(e) != 2 || e[0] != [2]any{"0", "x"} || e[1] != [2]any{"1", "y"} {
		t.Fatalf("%v", e)
	}
	e = siemEntries("a\U0001F600")
	if len(e) != 3 || e[0] != [2]any{"0", "a"} || e[1] != [2]any{"1", "\xed\xa0\xbd"} || e[2] != [2]any{"2", "\xed\xb8\x80"} {
		t.Fatalf("%q", e)
	}
	if len(siemEntries([]any{})) != 0 || len(siemEntries("")) != 0 || siemEntries(5.0) != nil || siemEntries(nil) != nil || siemEntries(true) != nil {
		t.Fatal("empty and scalar values have no entries")
	}
}

func TestSiemKillISO(t *testing.T) {
	cases := map[float64]string{
		0: "1970-01-01T00:00:00.000Z", -1: "1969-12-31T23:59:59.999Z", 1700000000123: "2023-11-14T22:13:20.123Z",
		86399999: "1970-01-01T23:59:59.999Z", 86400000: "1970-01-02T00:00:00.000Z", -86400000: "1969-12-31T00:00:00.000Z",
		-86400001: "1969-12-30T23:59:59.999Z", 951782400000: "2000-02-29T00:00:00.000Z", 1709164800000: "2024-02-29T00:00:00.000Z",
		1709251200000: "2024-03-01T00:00:00.000Z", 1697328000000: "2023-10-15T00:00:00.000Z", 1704067199999: "2023-12-31T23:59:59.999Z",
		8.64e15: "+275760-09-13T00:00:00.000Z", -8.64e15: "-271821-04-20T00:00:00.000Z",
		-62167219200000: "0000-01-01T00:00:00.000Z", -62198841600000: "-000001-01-01T00:00:00.000Z",
		253402300799999: "9999-12-31T23:59:59.999Z", 253402300800000: "+010000-01-01T00:00:00.000Z", 1.9: "1970-01-01T00:00:00.001Z",
		math.NaN(): "1970-01-01T00:00:00.000Z", math.Inf(1): "1970-01-01T00:00:00.000Z", math.Inf(-1): "1970-01-01T00:00:00.000Z",
		8.64e15 + 2: "1970-01-01T00:00:00.000Z",
	}
	for ms, want := range cases {
		if got := siemISO(ms); got != want {
			t.Fatalf("siemISO(%v)=%q want %q", ms, got, want)
		}
	}
	// a sweep over every era of the proleptic Gregorian calendar the standard library can format
	const day = int64(86400000)
	for ms := int64(-62135596800000); ms < 253402300800000; ms += 13*day + 12345678 {
		want := time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
		if got := siemISO(float64(ms)); got != want {
			t.Fatalf("siemISO(%d)=%q want %q", ms, got, want)
		}
	}
	for _, d := range []string{"1900-02-28", "1900-03-01", "2000-02-29", "2000-03-01", "2100-02-28", "2100-03-01", "2400-02-29", "2400-03-01", "0100-03-01", "0400-02-29"} {
		tm, err := time.Parse("2006-01-02", d)
		if err != nil {
			t.Fatal(err)
		}
		for _, off := range []int64{-1, 0, 1} {
			ms := tm.UnixMilli() + off
			if got, want := siemISO(float64(ms)), time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z"); got != want {
				t.Fatalf("siemISO(%d)=%q want %q", ms, got, want)
			}
		}
	}
}

func TestSiemKillQuote(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", `"plain"`},
		{"a\"b\\c", `"a\"b\\c"`},
		{"\b\f\n\r\t", `"\b\f\n\r\t"`},
		{"\x01\x1f\x10", `"\u0001\u001f\u0010"`},
		{"\x7f~ ", "\"\x7f~ \""},
		{"é  ", "\"é  \""},
		{"\U0001F600", "\"\U0001F600\""},
		{"\xff", "\"�\""},
		{"a\xc3", "\"a�\""},
		{"�", "\"�\""},
		{"\xed\xa0\xbd", `"\ud83d"`},
		{"\xed\xbf\xbf", `"\udfff"`},
		{"\xed\xb0\x80", `"\udc00"`},
		{"\xed\xa0\x80x", `"\ud800x"`},
		{"\xed\xc0\x80", "\"���\""},
		{"\xed\x9f\xbf", "\"퟿\""},
		{"\xed\xa0", "\"��\""},
		{"x\xed\xa0", "\"x��\""},
		{"", `""`},
	}
	for _, c := range cases {
		var sb strings.Builder
		siemQuote(&sb, c.in)
		if sb.String() != c.want {
			t.Fatalf("%q: %q want %q", c.in, sb.String(), c.want)
		}
	}
}

func TestSiemKillStringify(t *testing.T) {
	obj := siemNew().put("z", 1.0).put("a", []any{true, nil}).put("z", "again")
	cases := []struct {
		v    any
		want string
	}{
		{nil, "null"}, {true, "true"}, {false, "false"}, {"s", `"s"`}, {json.Number("1.50"), "1.5"},
		{math.Copysign(0, -1), "0"}, {math.NaN(), "null"}, {math.Inf(1), "null"}, {math.Inf(-1), "null"}, {7, "7"}, {int64(8), "8"},
		{[]any{}, "[]"}, {[]any{1, "a", nil}, `[1,"a",null]`}, {obj, `{"z":"again","a":[true,null]}`}, {siemNew(), "{}"},
		{map[string]any{"b": 1, "a": 2}, `{"a":2,"b":1}`}, {map[string]any{}, "{}"},
	}
	for _, c := range cases {
		var sb strings.Builder
		if err := siemStringify(&sb, c.v); err != nil || sb.String() != c.want {
			t.Fatalf("%v: %q %v want %q", c.v, sb.String(), err, c.want)
		}
	}
	for _, v := range []any{struct{}{}, []any{1, struct{}{}}, siemNew().put("k", struct{}{}), map[string]any{"k": struct{}{}}, []any{[]any{make(chan int)}}} {
		var sb strings.Builder
		if err := siemStringify(&sb, v); err == nil || !strings.HasPrefix(err.Error(), "siem: cannot serialize ") {
			t.Fatalf("%T: %v", v, err)
		}
	}
	if p := siemPlain(siemNew().put("a", []any{siemNew().put("b", 1.0)})); p.(map[string]any)["a"].([]any)[0].(map[string]any)["b"] != 1.0 {
		t.Fatalf("%v", p)
	}
}

func TestSiemKillCefExtEscape(t *testing.T) {
	cases := map[string]string{"a=b": `a\=b`, `a\b`: `a\\b`, "a\r\nb": `a\nb`, "a\rb": `a\nb`, "a\nb": `a\nb`, "a\r": `a\n`, "\r\n\r\n": `\n\n`, "\n\r": `\n\n`, "plain": "plain"}
	for in, want := range cases {
		if got := siemCefExtEscape(in); got != want {
			t.Fatalf("%q: %q want %q", in, got, want)
		}
	}
}

func TestSiemKillNormalize(t *testing.T) {
	if _, err := siemNormalize("x", SiemSerializeOptions{}); err == nil || err.Error() != "siem: the decision record must be an object" {
		t.Fatalf("%v", err)
	}
	chain := []any{
		map[string]any{"issuer": "", "holder": "a", "caveats": []any{1.0, 2.0, 3.0}},
		map[string]any{"holder": "b", "caveats": []any{1.0}},
		map[string]any{"holder": "c", "caveats": []any{1.0, 2.0, 3.0, 4.0}},
	}
	rec := map[string]any{"pcactn": map[string]any{"cap_chain": chain}}
	n, err := siemNormalize(rec, SiemSerializeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(n.hops) != 3 || n.hops[0].addedCaveats != 3 || n.hops[1].addedCaveats != 0 || n.hops[2].addedCaveats != 3 || !n.hops[0].isRoot || n.hops[1].isRoot {
		t.Fatalf("%+v", n.hops)
	}
	if n.hasPrincipal {
		t.Fatal("an empty issuer is no principal")
	}
	if n.approvers == nil || n.guardians == nil || n.roles == nil {
		t.Fatal("approver lists must be empty, not nil")
	}
	if d := time.Now().UnixMilli() - int64(n.now); d < 0 || d > 60000 {
		t.Fatalf("now defaults to the wall clock, got %v", n.now)
	}
	if n.depth != 2 || n.counter != -1 {
		t.Fatalf("depth %d counter %v", n.depth, n.counter)
	}
	rec["now"] = json.Number("12345")
	if n, _ = siemNormalize(rec, SiemSerializeOptions{}); n.now != 12345 {
		t.Fatalf("now %v", n.now)
	}
	rec["now"] = math.Inf(1)
	if n, _ = siemNormalize(rec, SiemSerializeOptions{}); n.now < 1e12 {
		t.Fatalf("an infinite now is ignored: %v", n.now)
	}
	// a proof that cannot be canonicalized has no digest
	rec["pcactn"] = map[string]any{"cap_chain": []any{}, "x": "\xed\xa0\xbd"}
	if n, _ = siemNormalize(rec, SiemSerializeOptions{}); n.proofDigest != "(undigestible)" {
		t.Fatalf("digest %q", n.proofDigest)
	}
	rec["pcactn"] = map[string]any{"cap_chain": []any{}}
	if n, _ = siemNormalize(rec, SiemSerializeOptions{}); n.proofDigest == "(undigestible)" || len(n.proofDigest) != 43 {
		t.Fatalf("digest %q", n.proofDigest)
	}
}
