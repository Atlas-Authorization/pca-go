package pca

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestAcpKillParseErrors(t *testing.T) {
	deep := func(open, mid, close string, n int) string {
		return strings.Repeat(open, n) + mid + strings.Repeat(close, n)
	}
	cases := []struct{ in, want string }{
		{"", "Unexpected end of JSON input"},
		{"   ", "Unexpected end of JSON input"},
		{"{} x", "Unexpected non-whitespace character after JSON"},
		{"1 2", "Unexpected non-whitespace character after JSON"},
		{`{"a":1,}`, "Expected property name in JSON"},
		{`{"a"`, "Expected ':' after property name in JSON"},
		{`{"a" 1}`, "Expected ':' after property name in JSON"},
		{`{"a":}`, "Unexpected token in JSON"},
		{`{"a":1 2}`, "Expected ',' or '}' after property value in JSON"},
		{`{"a":1`, "Expected ',' or '}' after property value in JSON"},
		{`{"a":1,"b":}`, "Unexpected token in JSON"},
		{`{`, "Expected property name in JSON"},
		{`[`, "Unexpected end of JSON input"},
		{`[1`, "Expected ',' or ']' after array element in JSON"},
		{`[1 2]`, "Expected ',' or ']' after array element in JSON"},
		{`[1,]`, "Unexpected token in JSON"},
		{`[,]`, "Unexpected token in JSON"},
		{`"abc`, "Unterminated string in JSON"},
		{"\"a\x01\"", "Bad control character in string literal in JSON"},
		{`"\`, "Unterminated string in JSON"},
		{`"\x"`, "Bad escaped character in JSON"},
		{`"\u00zz"`, "Bad Unicode escape in JSON"},
		{`"\u12"`, "Bad Unicode escape in JSON"},
		{`"\u`, "Bad Unicode escape in JSON"},
		{`-`, "No number after minus sign in JSON"},
		{`-x`, "No number after minus sign in JSON"},
		{`01`, "Unexpected non-whitespace character after JSON"},
		{`1.`, "Unterminated fractional number in JSON"},
		{`1.x`, "Unterminated fractional number in JSON"},
		{`1e`, "Exponent part is missing a number in JSON"},
		{`1e+`, "Exponent part is missing a number in JSON"},
		{`1ex`, "Exponent part is missing a number in JSON"},
		{`tru`, "Unexpected token in JSON"},
		{`nulll`, "Unexpected non-whitespace character after JSON"},
		{deep("[", "", "]", 514), "JSON nesting too deep"},
		{deep(`{"a":`, "1", "}", 513), "JSON nesting too deep"},
	}
	for _, c := range cases {
		v, err := acpParse(c.in)
		if err == nil || err.Error() != c.want || v != nil {
			t.Fatalf("%q: got (%v, %v) want error %q", c.in, v, err, c.want)
		}
	}
	for _, in := range []string{deep("[", "", "]", 513), deep(`{"a":`, "1", "}", 512), "[ ]", "{ }", " [ 1 , 2 ] "} {
		if _, err := acpParse(in); err != nil {
			t.Fatalf("%.40q: %v", in, err)
		}
	}
}

func TestAcpKillParseValues(t *testing.T) {
	str := func(in, want string) {
		t.Helper()
		v, err := acpParse(in)
		if err != nil || v != want {
			t.Fatalf("%s: (%q, %v) want %q", in, v, err, want)
		}
	}
	str(`"abc"`, "abc")
	str(`"\"\\\/\b\f\n\r\t"`, "\"\\/\b\f\n\r\t")
	str(`"Aéé"`, "Aéé")
	str(`"aA"`, "aA")
	str(`"😀"`, "\U0001F600")
	str(`"😀x"`, "\U0001F600x")
	str(`"\ud83d"`, "\xed\xa0\xbd")
	str(`"\ud83dX"`, "\xed\xa0\xbdX")
	str(`"\ud83dA"`, "\xed\xa0\xbdA")
	str(`"\ude00"`, "\xed\xb8\x80")
	str(`"\ud83d\ud83d"`, "\xed\xa0\xbd\xed\xa0\xbd")
	str(`"😀😀"`, "\U0001F600\U0001F600")
	str(`"\ud83d\"`+`"`, "\xed\xa0\xbd\"")
	str(`"`+"é"+`"`, "é")
	for _, n := range []string{"0", "-0", "7", "-12", "123456789012345678901234567890", "1.5", "-0.25", "1e5", "1E+5", "1.5e-3", "0.0"} {
		v, err := acpParse(n)
		if err != nil || v != json.Number(n) {
			t.Fatalf("%s: (%v, %v)", n, v, err)
		}
	}
	if v, err := acpParse(" true "); err != nil || v != true {
		t.Fatal("true")
	}
	if v, err := acpParse("false"); err != nil || v != false {
		t.Fatal("false")
	}
	if v, err := acpParse("null"); err != nil || v != nil {
		t.Fatal("null")
	}
	v, err := acpParse(`{"a":1,"b":[true,{"c":null}],"a":"last"}`)
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["a"] != "last" || len(m) != 2 {
		t.Fatalf("duplicate member: %v", m)
	}
	l := m["b"].([]any)
	if len(l) != 2 || l[0] != true || l[1].(map[string]any)["c"] != nil {
		t.Fatalf("%v", l)
	}
	if v, _ := acpParse("[]"); len(v.([]any)) != 0 {
		t.Fatal("empty array")
	}
	if v, _ := acpParse("{}"); len(v.(map[string]any)) != 0 {
		t.Fatal("empty object")
	}
}

func TestAcpKillStringify(t *testing.T) {
	cases := []struct {
		v    any
		want string
	}{
		{nil, "null"}, {true, "true"}, {false, "false"}, {"a\"b", `"a\"b"`},
		{[]any{}, "[]"}, {[]any{1.0, acpU, nil, "x"}, `[1,null,null,"x"]`},
		{float64(5), "5"}, {math.NaN(), "null"}, {math.Inf(1), "null"}, {math.Inf(-1), "null"}, {json.Number("1.50"), "1.5"},
		{struct{}{}, "null"}, {math.Copysign(0, -1), "0"},
		{map[string]any{"b": 1.0, "a": 2.0, "10": 3.0, "2": 4.0, "x402Version": 5.0, "error": 6.0, "accepts": 7.0},
			`{"2":4,"10":3,"x402Version":5,"error":6,"accepts":7,"a":2,"b":1}`},
		{acpObj{{"u", acpU}, {"a", 1.0}, {"v", acpU}, {"b", "x"}, {"w", acpU}}, `{"a":1,"b":"x"}`},
		{acpObj{}, "{}"}, {acpObj{{"only", acpU}}, "{}"},
		{map[string]any{"z": []any{map[string]any{"b": nil, "a": true}}}, `{"z":[{"a":true,"b":null}]}`},
	}
	for _, c := range cases {
		if got := acpStringify(c.v); got != c.want {
			t.Fatalf("%v: %q want %q", c.v, got, c.want)
		}
	}
}

func TestAcpKillKeyOrder(t *testing.T) {
	less := []struct{ a, b string }{
		{"1", "2"}, {"2", "10"}, {"1", "x402Version"}, {"1", "a"}, {"x402Version", "error"}, {"error", "resource"}, {"error", "zzz"},
		{"a", "b"}, {"a", "ab"}, {"\U0001F600", "￿"}, {"schema", "a"}, {"09", "1x"},
	}
	for _, c := range less {
		if !acpKeyLess(c.a, c.b) {
			t.Fatalf("%q must sort before %q", c.a, c.b)
		}
		if acpKeyLess(c.b, c.a) {
			t.Fatalf("%q must not sort before %q", c.b, c.a)
		}
	}
	for _, k := range []string{"1", "error", "zzz"} {
		if acpKeyLess(k, k) {
			t.Fatalf("%q sorts before itself", k)
		}
	}
}

func TestAcpKillHelpers(t *testing.T) {
	if acpFinite(math.Inf(-1)) || acpFinite(math.Inf(1)) || acpFinite(math.NaN()) || !acpFinite(1.0) || acpFinite("1") || acpFinite(acpU) {
		t.Fatal("acpFinite")
	}
	for _, u := range []uint16{0xD7FF, 0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0xE000, 'a'} {
		got := acpUnitString(u)
		if u >= 0xD800 && u <= 0xDFFF {
			want := string([]byte{0xE0 | byte(u>>12), 0x80 | byte((u>>6)&0x3f), 0x80 | byte(u&0x3f)})
			if got != want {
				t.Fatalf("%#x: % x want % x", u, got, want)
			}
		} else if got != string(rune(u)) {
			t.Fatalf("%#x: %q", u, got)
		}
	}
}

func TestAcpKillCheckPaymentAuthority(t *testing.T) {
	req := func() map[string]any {
		return map[string]any{"amount": json.Number("100"), "currency": "USD", "merchant": "m"}
	}
	if _, err := AcpCheckPaymentAuthority(map[string]any{}, nil); err == nil || !strings.Contains(err.Error(), "reading 'amount'") {
		t.Fatalf("null request: %v", err)
	}
	if _, err := AcpCheckPaymentAuthority(map[string]any{}, acpU); err == nil {
		t.Fatal("undefined request")
	}
	auth := map[string]any{"merchants": nil, "categories": nil}
	if r, err := AcpCheckPaymentAuthority(auth, req()); err != nil || r["ok"] != true {
		t.Fatalf("%v %v", r, err)
	}
	if _, err := AcpCheckPaymentAuthority(map[string]any{"merchants": "m", "categories": nil}, req()); err == nil || !strings.Contains(err.Error(), "merchants.includes") {
		t.Fatalf("merchants not a list: %v", err)
	}
	if _, err := AcpCheckPaymentAuthority(map[string]any{"merchants": nil, "categories": "c"}, req()); err == nil || !strings.Contains(err.Error(), "categories.includes") {
		t.Fatalf("categories not a list: %v", err)
	}
	r, err := AcpCheckPaymentAuthority(map[string]any{"merchants": []any{"x"}, "categories": nil}, req())
	if err != nil || r["ok"] != false || r["reason"] != `merchant "m" is not in the authorized allowlist` {
		t.Fatalf("%v %v", r, err)
	}
	r, err = AcpCheckPaymentAuthority(map[string]any{"merchants": nil, "categories": []any{"food"}}, req())
	if err != nil || r["reason"] != "the proof constrains merchant categories but no category was supplied" {
		t.Fatalf("%v %v", r, err)
	}
	q := req()
	q["category"] = "toys"
	r, err = AcpCheckPaymentAuthority(map[string]any{"merchants": nil, "categories": []any{"food"}}, q)
	if err != nil || r["reason"] != `category "toys" is not in the authorized allowlist` {
		t.Fatalf("%v %v", r, err)
	}
	q["category"] = "food"
	if r, err = AcpCheckPaymentAuthority(map[string]any{"merchants": nil, "categories": []any{"food"}}, q); err != nil || r["ok"] != true {
		t.Fatalf("%v %v", r, err)
	}
	r, _ = AcpCheckPaymentAuthority(map[string]any{"merchants": nil, "categories": nil, "humanPresentRequired": true}, req())
	if r["ok"] != false {
		t.Fatal("human present required")
	}
}

func TestAcpKillSigningSeed(t *testing.T) {
	seed := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	good := func() map[string]any { return map[string]any{"kty": "OKP", "crv": "Ed25519", "d": seed} }
	if s, err := acpSigningSeed(good(), "EdDSA"); err != nil || len(s) != 32 {
		t.Fatalf("%v", err)
	}
	bad := func(key, alg any, want string) {
		t.Helper()
		if _, err := acpSigningSeed(key, alg); err == nil || err.Error() != want {
			t.Fatalf("%v %v: %v want %q", key, alg, err, want)
		}
	}
	bad(good(), "ES256", "Invalid key for this operation")
	bad(good(), nil, "Invalid key for this operation")
	bad("key", "EdDSA", "Invalid key for this operation")
	k := good()
	k["kty"] = "EC"
	bad(k, "EdDSA", "Invalid key for this operation")
	k = good()
	k["crv"] = "P-256"
	bad(k, "EdDSA", "Invalid key for this operation")
	k = good()
	delete(k, "d")
	bad(k, "EdDSA", "a private key is required to sign")
	k = good()
	k["d"] = base64.RawURLEncoding.EncodeToString(make([]byte, 31))
	bad(k, "EdDSA", "Invalid Ed25519 private key")
}
