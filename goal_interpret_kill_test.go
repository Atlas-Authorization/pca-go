package pca

import (
	"reflect"
	"strings"
	"testing"
)

func giPanics(f func()) (panicked bool) {
	defer func() { panicked = recover() != nil }()
	f()
	return
}

func giBytes(set string) func(byte) bool {
	return func(c byte) bool { return strings.IndexByte(set, c) >= 0 }
}

func TestGoalInterpretCharClasses(t *testing.T) {
	const idSet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	isID, isDig := giBytes(idSet), giBytes("0123456789")
	for c := 0; c < 256; c++ {
		if goalInterpretIsIDChar(byte(c)) != isID(byte(c)) || goalInterpretIsDigit(byte(c)) != isDig(byte(c)) {
			t.Fatalf("char class differs at %d", c)
		}
	}
	if got := goalInterpretASCIILower("@AZ[`az{É"); got != "@az[`az{É" {
		t.Fatalf("%q", got)
	}
	if got := goalInterpretCI("a1`{-") + goalInterpretCI("z"); got != "[Aa]1`{-[Zz]" {
		t.Fatalf("%q", got)
	}
}

func TestGoalInterpretU16(t *testing.T) {
	tu := goalInterpretNewU16("a\U0001F600b")
	if !reflect.DeepEqual(tu.u, []uint16{'a', 0xD83D, 0xDE00, 'b'}) || !reflect.DeepEqual(tu.at, []int{0, 1, 1, 1, 1, 3, 4}) {
		t.Fatalf("%v %v", tu.u, tu.at)
	}
	// U+10000 is the first code point that needs a surrogate pair
	if u := goalInterpretNewU16("\U00010000").u; !reflect.DeepEqual(u, []uint16{0xD800, 0xDC00}) {
		t.Fatalf("%v", u)
	}
	if u := goalInterpretNewU16("￿").u; !reflect.DeepEqual(u, []uint16{0xFFFF}) {
		t.Fatalf("%v", u)
	}
	for _, c := range []struct {
		a, b int
		want string
	}{{0, 4, "a\U0001F600b"}, {-5, 1, "a"}, {0, 99, "a\U0001F600b"}, {3, 4, "b"}, {1, 1, ""}, {2, 1, ""}, {0, 2, "a�"}, {2, 4, "�b"}} {
		if got := tu.slice(c.a, c.b); got != c.want {
			t.Fatalf("slice(%d,%d) = %q", c.a, c.b, got)
		}
	}
	if goalInterpretLower("AİB") != "ai̇b" {
		t.Fatal("U+0130 lower-cases to i + U+0307")
	}
}

func TestGoalInterpretIDs(t *testing.T) {
	for _, c := range []struct {
		text, pfx string
		want      []any
	}{
		{"cust:ab cust:c", "cust:", []any{"cust:ab", "cust:c"}},
		{"x cust:", "cust:", []any{}},
		{"xcust:a", "cust:", []any{}},
		{"-cust:a _cust:b 0cust:c", "cust:", []any{}},
		{"/cust:a", "cust:", []any{"cust:a"}},
		{"cust:aZ_-09/x", "cust:", []any{"cust:aZ_-09"}},
		{"cust:", "cust:", []any{}},
		{"cust:a", "cust:", []any{"cust:a"}},
		{"u_1,u_2", "u_", []any{"u_1", "u_2"}},
	} {
		if got := goalInterpretIDs(c.text, c.pfx); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%q: %#v", c.text, got)
		}
	}
}

func TestGoalInterpretDomains(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []any
	}{
		{"visit example.com now", []any{"example.com"}},
		{"www.example.com", []any{"www.example.com"}},
		{"a.io b.dev", []any{"a.io", "b.dev"}},
		{"x.ab.cd", []any{"x.ab.cd"}},
		{"x.abc.d", []any{"x.abc"}},
		{"a.b.c.d", []any{}},
		{"foo.c", []any{}},
		{"x.comX", []any{}},
		{"Ax.com", []any{}},
		{"a.bc2", []any{}},
		{"a.b2", []any{}},
		{"-x.com", []any{"-x.com"}},
		{"x.com,", []any{"x.com"}},
		{"0a.co", []any{"0a.co"}},
		{"..x.co", []any{}},
		{"z.zz", []any{"z.zz"}},
	} {
		if got := goalInterpretDomains(c.in); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%q: %#v want %#v", c.in, got, c.want)
		}
	}
}

func TestGoalInterpretQuoteAndStringify(t *testing.T) {
	if got := goalInterpretQuote("a\"b\\c\b\f\n\r\t\x01\x1f  é"); got != `"a\"b\\c\b\f\n\r\t\u0001\u001f `+" é"+`"` {
		t.Fatalf("%s", got)
	}
	if got := goalInterpretQuote("\x20"); got != `" "` {
		t.Fatalf("%s", got)
	}
	if got := goalInterpretQuote("\xed\xa0\x80\xed\xbf\xbf"); got != `"𐏿"` {
		t.Fatalf("%s", got)
	}
	// U+D7FF encodes as ED 9F BF: not a surrogate; a truncated ED A0 at the end is kept as is
	if got := goalInterpretQuote("\xed\x9f\xbf"); got != "\"\xed\x9f\xbf\"" {
		t.Fatalf("%q", got)
	}
	if got := goalInterpretQuote("\xed\xa0"); got != "\"\xed\xa0\"" {
		t.Fatalf("%q", got)
	}
	if got := goalInterpretStringify(map[string]any{"b": []any{nil, true, false, "s", anlUndef, jsNumber(1.5)}, "a": anlUndef, "c": map[string]any{}}); got != `{"b":[null,true,false,"s",null,1.5],"c":{}}` {
		t.Fatalf("%s", got)
	}
	if goalInterpretStringify(struct{}{}) != "null" {
		t.Fatal("unknown values stringify as null")
	}
	if goalInterpretMember("k", anlUndef) != "" || goalInterpretMember("k", "v") != `"k":"v"` {
		t.Fatal("member")
	}
	if got := goalInterpretObject("", `"a":1`, "", `"b":2`); got != `{"a":1,"b":2}` {
		t.Fatal(got)
	}
	if got := goalInterpretObject(); got != "{}" {
		t.Fatal(got)
	}
	if !goalInterpretSafeInt(jsNumber(5)) || goalInterpretSafeInt(jsNumber(1.5)) || goalInterpretSafeInt(jsNumber(9007199254740992)) || !goalInterpretSafeInt(jsNumber(9007199254740991)) || goalInterpretSafeInt("5") {
		t.Fatal("safe int")
	}
	if got := goalInterpretUniq([]any{"a", "b", "a", "c", "b"}); !reflect.DeepEqual(got, []any{"a", "b", "c"}) {
		t.Fatalf("%v", got)
	}
}

func TestGoalInterpretLookaheadsAndWords(t *testing.T) {
	for s, want := range map[string]bool{".5": true, ",5": true, " .5": true, ".": false, ".a": false, " x": false, "": false, "5": false, " ": false} {
		if got := goalInterpretLookahead1(s); got != want {
			t.Fatalf("lookahead1(%q) = %v", s, got)
		}
	}
	for s, want := range map[string]bool{"dollars": true, "DOLLAR": true, " euro": true, "eu": false, "xyz": false, "pounds": true, "pound": false, "yen": true,
		"USD": true, "gbp x": true, "jpy": true, "": false, " ": false, "EUR": true} {
		if got := goalInterpretLookahead2(s); got != want {
			t.Fatalf("lookahead2(%q) = %v", s, got)
		}
	}
	for _, c := range []struct {
		words, w string
		want     bool
	}{
		{"allow up to", "up", true}, {"group", "up", false}, {"up_x", "up", false}, {"up-x", "up", true}, {"_up", "up", false},
		{"x up", "up", true}, {"up", "up", true}, {"a1up", "up", false}, {"up9", "up", false}, {"", "up", false},
		{"dark blue sky", "dark blue", true}, {"darkblue", "dark blue", false},
	} {
		if got := goalInterpretHasWord(c.words, c.w); got != c.want {
			t.Fatalf("hasWord(%q,%q) = %v", c.words, c.w, got)
		}
	}
}

func giOnt() map[string]any {
	return map[string]any{"types": []any{map[string]any{"id": "user", "id_prefix": "u_"}, map[string]any{"id": "bare"}}}
}

func giExtractOnt() map[string]any {
	return map[string]any{"types": []any{map[string]any{"id": "user", "id_prefix": "u_"}}}
}

func giCounts(t *testing.T, text string) []map[string]any {
	t.Helper()
	return goalInterpretMaps(goalExtractCandidates(text, giExtractOnt(), nil)["counts"])
}

func TestGoalExtractCandidatesCounts(t *testing.T) {
	cs := giCounts(t, "Allow up to 5 queries")
	if len(cs) != 1 || jsF(cs[0]["n"]) != 5 || cs[0]["before"] != "allow up to " || cs[0]["after"] != " queries" {
		t.Fatalf("%v", cs)
	}
	for text, n := range map[string]float64{"twice": 2, "once": 1, "ONE TIME": 1, "call 123456 times": 123456} {
		cs := giCounts(t, text)
		if len(cs) != 1 || jsF(cs[0]["n"]) != n {
			t.Fatalf("%q: %v", text, cs)
		}
	}
	for _, text := range []string{"$5 per day", "usd 5", "3.5", "1,5 x", "5 dollars", "5 eur", "5 .5", "12-x", "7x", "1234567", "€ 4", "£4", "¥4", "USD 4"} {
		if cs := giCounts(t, text); len(cs) != 0 {
			t.Fatalf("%q must not yield a count: %v", text, cs)
		}
	}
	if cs := giCounts(t, "once-x"); len(cs) != 1 || jsF(cs[0]["n"]) != 1 {
		t.Fatalf("a word count is not dropped for an id char after it: %v", cs)
	}
	if cs := giCounts(t, "5 -x"); len(cs) != 1 {
		t.Fatalf("a space separates: %v", cs)
	}
	long := strings.Repeat("z", 50) + " 5 " + strings.Repeat("y", 30)
	cs = giCounts(t, long)
	if len(cs) != 1 || len(cs[0]["before"].(string)) != 40 || len(cs[0]["after"].(string)) != 18 {
		t.Fatalf("windows are 40 before and 18 after: %q %q", cs[0]["before"], cs[0]["after"])
	}
}

func TestGoalExtractCandidatesAmountsAndIDs(t *testing.T) {
	c := goalExtractCandidates("pay $12.50 to u_ab and u_cd and x_zz", giExtractOnt(), nil)
	am := goalInterpretMaps(c["amounts"])
	if len(am) != 1 || am[0]["ccy"] != "USD" || jsF(am[0]["minor"]) != 1250 || am[0]["before"] != "pay " {
		t.Fatalf("%v", am)
	}
	if !reflect.DeepEqual(c["ids"], []any{"u_ab", "u_cd"}) {
		t.Fatalf("%v", c["ids"])
	}
	if jsF(c["ambiguousAmounts"]) != 0 || c["words"] != "pay $12.50 to u_ab and u_cd and x_zz" {
		t.Fatalf("%v", c)
	}
	// EUR word, a symbol, and an unknown code that counts as ambiguous
	c = goalExtractCandidates("EUR 5 or £7 or ZZZ 9", giExtractOnt(), nil)
	am = goalInterpretMaps(c["amounts"])
	if len(am) != 2 || am[0]["ccy"] != "EUR" || jsF(am[0]["minor"]) != 500 || am[1]["ccy"] != "GBP" || jsF(am[1]["minor"]) != 700 {
		t.Fatalf("%v", am)
	}
	c = goalExtractCandidates("5 dollars, 7 yen, 3 euros", giExtractOnt(), nil)
	am = goalInterpretMaps(c["amounts"])
	if len(am) != 3 || am[0]["ccy"] != "USD" || am[1]["ccy"] != "JPY" || jsF(am[1]["minor"]) != 7 || am[2]["ccy"] != "EUR" {
		t.Fatalf("%v", am)
	}
	// a malformed amount is ambiguous, never guessed
	c = goalExtractCandidates("$1.234", giExtractOnt(), nil)
	if jsF(c["ambiguousAmounts"]) != 1 || len(goalInterpretMaps(c["amounts"])) != 0 {
		t.Fatalf("%v", c)
	}
	if d := goalExtractCandidates("see example.com", giExtractOnt(), nil)["domains"]; !reflect.DeepEqual(d, []any{"example.com"}) {
		t.Fatalf("%v", d)
	}
}

func TestGoalInterpretFillSlot(t *testing.T) {
	ont := giOnt()
	cands := func(m map[string]any) map[string]any {
		c := map[string]any{"words": "", "ids": []any{}, "amounts": []any{}, "counts": []any{}, "domains": []any{}, "ambiguousAmounts": goalNum(0)}
		for k, v := range m {
			c[k] = v
		}
		return c
	}
	fill := func(s map[string]any, c map[string]any, moneySlots int, others ...any) (any, string, bool) {
		return goalInterpretFillSlot(s, ont, c, moneySlots, others)
	}
	check := func(name string, v any, reason string, ok bool, wv any, wr string, wok bool) {
		t.Helper()
		if !reflect.DeepEqual(v, wv) || reason != wr || ok != wok {
			t.Fatalf("%s: %#v %q %v, want %#v %q %v", name, v, reason, ok, wv, wr, wok)
		}
	}
	// ids
	idc := cands(map[string]any{"ids": []any{"u_a", "x_b", "u_a"}})
	v, r, ok := fill(map[string]any{"kind": "id", "of": "user"}, idc, 0)
	check("id", v, r, ok, "u_a", "", true)
	v, r, ok = fill(map[string]any{"kind": "id", "of": "user"}, cands(map[string]any{"ids": []any{"u_a", "u_b"}}), 0)
	check("id ambiguous", v, r, ok, nil, "ambiguous: several ids", false)
	v, r, ok = fill(map[string]any{"kind": "id", "of": "user"}, cands(map[string]any{"ids": []any{"x"}}), 0)
	check("id none", v, r, ok, nil, "not found", false)
	v, r, ok = fill(map[string]any{"kind": "id_list", "of": "user"}, cands(map[string]any{"ids": []any{"u_a", "x_b", "u_c", "u_a"}}), 0)
	check("id_list", v, r, ok, []any{"u_a", "u_c"}, "", true)
	v, r, ok = fill(map[string]any{"kind": "id_list", "of": "user"}, cands(nil), 0)
	check("id_list none", v, r, ok, nil, "not found", false)
	v, r, ok = fill(map[string]any{"kind": "id", "of": "nope"}, cands(map[string]any{"ids": []any{"anything"}}), 0)
	check("unknown type has an empty prefix", v, r, ok, "anything", "", true)
	v, r, ok = fill(map[string]any{"kind": "id", "of": "bare"}, cands(map[string]any{"ids": []any{"anything"}}), 0)
	check("untyped prefix", v, r, ok, "anything", "", true)
	if !giPanics(func() {
		goalInterpretFillSlot(map[string]any{"kind": "id", "of": "p"}, map[string]any{"types": []any{map[string]any{"id": "p", "id_prefix": jsNumber(5)}}}, cands(map[string]any{"ids": []any{"a"}}), 0, nil)
	}) {
		t.Fatal("a non-string prefix is a reference throw")
	}

	// money
	am := func(ccy string, minor float64, before string) any {
		return map[string]any{"ccy": ccy, "minor": jsNumber(minor), "before": before}
	}
	ms := map[string]any{"kind": "money", "ccy": "USD"}
	v, r, ok = fill(ms, cands(map[string]any{"amounts": []any{am("USD", 500, "")}}), 1)
	check("money", v, r, ok, map[string]any{"ccy": "USD", "minor": jsNumber(500)}, "", true)
	v, r, ok = fill(ms, cands(map[string]any{"amounts": []any{am("USD", 500, ""), am("EUR", 5, "")}}), 1)
	check("money other ccy", v, r, ok, nil, "an amount in another currency: never convert or guess", false)
	v, r, ok = fill(ms, cands(map[string]any{"amounts": []any{am("USD", 500, "")}, "ambiguousAmounts": goalNum(1)}), 1)
	check("money ambiguous", v, r, ok, nil, "an amount in the text is ambiguous or untyped: never guess which one is the limit", false)
	v, r, ok = fill(ms, cands(map[string]any{"amounts": []any{am("USD", 500, ""), am("USD", 600, "")}}), 1)
	check("money several", v, r, ok, nil, "ambiguous: several amounts", false)
	v, r, ok = fill(ms, cands(nil), 1)
	check("money none", v, r, ok, nil, "not found", false)
	two := cands(map[string]any{"amounts": []any{am("USD", 500, "at most "), am("USD", 100, "at least ")}})
	v, r, ok = fill(map[string]any{"kind": "money", "ccy": "USD", "cue": []any{"most", "max"}}, two, 2)
	check("money cue picks one", v, r, ok, map[string]any{"ccy": "USD", "minor": jsNumber(500)}, "", true)
	v, r, ok = fill(ms, two, 2)
	check("money no cue with two slots", v, r, ok, nil, "not found", false)
	v, r, ok = fill(map[string]any{"kind": "money", "ccy": "USD", "cue": []any{}}, two, 2)
	check("money empty cue with two slots", v, r, ok, nil, "not found", false)
	v, r, ok = fill(map[string]any{"kind": "money", "ccy": "USD", "cue": "mx"}, two, 2)
	check("string cue iterates characters", v, r, ok, map[string]any{"ccy": "USD", "minor": jsNumber(500)}, "", true)
	if !giPanics(func() { goalInterpretCue(jsNumber(3)) }) {
		t.Fatal("a numeric cue has no length")
	}

	// counts
	cn := func(n float64, before, after string) any {
		return map[string]any{"n": goalNum(int64(n)), "before": before, "after": after}
	}
	qs := map[string]any{"kind": "count", "name": "max_queries"}
	v, r, ok = fill(qs, cands(map[string]any{"counts": []any{cn(5, "", " queries per day"), cn(3, "", " days")}}), 0)
	check("count named", v, r, ok, map[string]any{"n": goalNum(5)}, "", true)
	v, r, ok = fill(qs, cands(map[string]any{"counts": []any{cn(5, "", " queries"), cn(6, "", " queries")}}), 0)
	check("count named twice", v, r, ok, nil, "ambiguous: several counts", false)
	v, r, ok = fill(qs, cands(map[string]any{"counts": []any{cn(5, "", " queries"), cn(5, "", " queries")}}), 0)
	check("count same value twice", v, r, ok, map[string]any{"n": goalNum(5)}, "", true)
	v, r, ok = fill(qs, cands(map[string]any{"counts": []any{cn(5, "", " x")}}), 0)
	check("lone unnamed count", v, r, ok, map[string]any{"n": goalNum(5)}, "", true)
	v, r, ok = fill(qs, cands(map[string]any{"counts": []any{cn(5, "", " x"), cn(6, "", " y")}}), 0)
	check("two unnamed counts", v, r, ok, nil, "not found", false)
	v, r, ok = fill(qs, cands(nil), 0)
	check("no counts", v, r, ok, nil, "not found", false)
	cue := map[string]any{"kind": "count", "name": "max_x", "cue": []any{"per"}}
	v, r, ok = fill(cue, cands(map[string]any{"counts": []any{cn(5, "limit per ", " z"), cn(6, "other ", " z")}}), 0)
	check("count cue", v, r, ok, map[string]any{"n": goalNum(5)}, "", true)
	v, r, ok = fill(cue, cands(map[string]any{"counts": []any{cn(5, "x ", " z")}}), 0)
	check("a cued slot never takes a lone uncued count", v, r, ok, nil, "not found", false)
	days := map[string]any{"kind": "count", "name": "max_days"}
	v, r, ok = fill(cue, cands(map[string]any{"counts": []any{cn(5, "per ", " days"), cn(6, "per ", " z")}}), 0, days)
	check("count claimed by another slot is excluded", v, r, ok, map[string]any{"n": goalNum(6)}, "", true)
	if got := goalSlotStems(map[string]any{"name": "max_queries_tags_ab_class"}); !reflect.DeepEqual(got, []string{"queri", "tag", "clas"}) {
		t.Fatalf("%v", got)
	}

	// enums, text lists, unsupported kinds
	es := map[string]any{"kind": "enum", "values": []any{"red", "dark_blue"}}
	v, r, ok = fill(es, cands(map[string]any{"words": "i like dark blue"}), 0)
	check("enum", v, r, ok, "dark_blue", "", true)
	v, r, ok = fill(es, cands(map[string]any{"words": "red or dark blue"}), 0)
	check("enum ambiguous", v, r, ok, nil, "ambiguous: several values", false)
	v, r, ok = fill(es, cands(map[string]any{"words": "green"}), 0)
	check("enum none", v, r, ok, nil, "not found", false)
	v, r, ok = fill(map[string]any{"kind": "enum"}, cands(map[string]any{"words": "red"}), 0)
	check("enum without values", v, r, ok, nil, "not found", false)
	v, r, ok = fill(map[string]any{"kind": "enum_list", "values": []any{"red", "dark_blue"}}, cands(map[string]any{"words": "red or dark blue"}), 0)
	check("enum_list", v, r, ok, []any{"red", "dark_blue"}, "", true)
	v, r, ok = fill(map[string]any{"kind": "enum_list", "values": []any{"red"}}, cands(map[string]any{"words": "blue"}), 0)
	check("enum_list none", v, r, ok, nil, "not found", false)
	v, r, ok = fill(map[string]any{"kind": "text_list"}, cands(map[string]any{"domains": []any{"a.com", "b.org", "a.com"}}), 0)
	check("text_list", v, r, ok, []any{"a.com", "b.org"}, "", true)
	v, r, ok = fill(map[string]any{"kind": "text_list"}, cands(nil), 0)
	check("text_list none", v, r, ok, nil, "not found", false)
	for _, k := range []string{"duration", "instant"} {
		v, r, ok = fill(map[string]any{"kind": k}, cands(nil), 0)
		check(k, v, r, ok, nil, "unsupported in free text", false)
	}
	if !giPanics(func() { fill(map[string]any{"kind": "wat"}, cands(nil), 0) }) {
		t.Fatal("an unknown slot kind is a reference throw")
	}
}

func TestGoalInterpretKeyAndMisc(t *testing.T) {
	if goalInterpretKey("name") != "name" {
		t.Fatal("key")
	}
	if !goalInterpretNamedBy(map[string]any{"name": "max_queries"}, map[string]any{"after": "many queries"}) ||
		goalInterpretNamedBy(map[string]any{"name": "max_queries"}, map[string]any{"after": "many"}) {
		t.Fatal("namedBy")
	}
	if !goalInterpretAnyIn([]string{"a", "b"}, "xb") || goalInterpretAnyIn([]string{"a"}, "xb") || goalInterpretAnyIn(nil, "xb") {
		t.Fatal("anyIn")
	}
	h := goalInterpretHole("hid", "q?")
	if h["hid"] != "hid" || h["q"] != "q?" || h["global"] != true || len(h["domain"].([]any)) != 0 || len(h["affects"].([]any)) != 0 {
		t.Fatalf("%v", h)
	}
}

func giU16(s string) []uint16 { return goalInterpretNewU16(s).u }

func TestGoalInterpretMoneyEnd(t *testing.T) {
	for _, c := range []struct {
		in   []uint16
		want bool
	}{
		{giU16("$"), true}, {giU16("$ "), true}, {giU16("€"), true}, {giU16("£ "), true}, {giU16("¥"), true}, {giU16("$ "), true},
		{nil, false}, {giU16(" "), false}, {giU16("$  "), false}, {giU16("a"), false},
		{giU16("usd"), true}, {giU16("EUR "), true}, {giU16("gbp"), true}, {giU16("JpY"), true}, {giU16("abc"), false}, {giU16("sd"), false},
		{giU16(" usd"), true}, {giU16("-usd"), true}, {giU16("xusd"), false}, {giU16("Ausd"), false}, {giU16("9usd"), false}, {giU16("_usd"), false},
		{[]uint16{0x175, 's', 'd'}, false}, {[]uint16{'u', 's', 0x164}, false},
	} {
		if got := goalInterpretMoneyEnd(c.in); got != c.want {
			t.Fatalf("MoneyEnd(%q) = %v", string(utf16Decode(c.in)), got)
		}
	}
	isWord := func(c uint16) bool {
		return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	for c := uint16(0); c < 0x100; c++ {
		if goalInterpretWordUnit(c) != isWord(c) {
			t.Fatalf("word unit differs at %d", c)
		}
		if got := goalInterpretMoneyEnd([]uint16{c, 'u', 's', 'd'}); got != !isWord(c) {
			t.Fatalf("MoneyEnd before usd with a leading %d = %v", c, got)
		}
	}
}

func utf16Decode(u []uint16) []rune {
	out := []rune{}
	for _, x := range u {
		out = append(out, rune(x))
	}
	return out
}
