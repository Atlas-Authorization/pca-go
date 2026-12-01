package pca

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

// Mutation kills for wallet_card.go.

func TestL5gWalletUnitsToString(t *testing.T) {
	for _, c := range []struct {
		in   []uint16
		want string
	}{
		{[]uint16{0xD83D, 0xDE00}, "\U0001F600"},
		{[]uint16{0xD800, 0xDC00}, "\U00010000"},
		{[]uint16{0xDBFF, 0xDFFF}, "\U0010FFFF"},
		{[]uint16{0xD800}, "\xed\xa0\x80"},
		{[]uint16{0xDFFF}, "\xed\xbf\xbf"},
		{[]uint16{0xDBFF}, "\xed\xaf\xbf"},
		{[]uint16{0xDC00, 0xDC00}, "\xed\xb0\x80\xed\xb0\x80"},
		{[]uint16{0xD800, 0xE000}, "\xed\xa0\x80"},
		{[]uint16{0xD7FF, 'a'}, "퟿a"},
	} {
		if got := walletUnitsToString(c.in); got != c.want {
			t.Fatalf("%x -> %q, want %q", c.in, got, c.want)
		}
	}
}

func TestL5gWalletCharClasses(t *testing.T) {
	for u, want := range map[uint16]bool{
		0x08: false, 0x09: true, 0x0D: true, 0x0E: false, 0x20: true, 0xA0: true, 0x1680: true,
		0x1FFF: false, 0x2000: true, 0x200A: true, 0x200B: false, 0x2028: true, 0x2029: true, 0x202A: false,
		0x202F: true, 0x205F: true, 0x3000: true, 0xFEFF: true, 'a': false,
	} {
		if got := walletIsSpace(u); got != want {
			t.Fatalf("space %#x = %v", u, got)
		}
	}
	for u, want := range map[uint16]bool{
		0x00: true, 0x1F: true, 0x20: false, 0x7E: false, 0x7F: true, 0x9F: true, 0xA0: false,
		0x200A: false, 0x200B: true, 0x200F: true, 0x2010: false, 0x2027: false, 0x2028: true, 0x202E: true, 0x202F: false,
		0x2065: false, 0x2066: true, 0x2069: true, 0x206A: false,
	} {
		if got := walletIsCtrl(u); got != want {
			t.Fatalf("ctrl %#x = %v", u, got)
		}
	}
	for c, want := range map[byte]bool{'a': true, 'z': true, 'A': true, 'Z': true, '`': false, '{': false, '@': false, '[': false, '0': false} {
		if isASCIILetter(c) != want {
			t.Fatalf("letter %q", c)
		}
	}
}

func TestL5gWalletGroupExponentAndNumFact(t *testing.T) {
	if got := walletGroup("-1234"); got != "-1234" {
		t.Fatalf("a sign is not a digit: %q", got)
	}
	if got := walletGroup("x123"); got != "x123" {
		t.Fatalf("a leading letter: %q", got)
	}
	if got := walletGroup("1234567"); got != "1,234,567" {
		t.Fatalf("grouping: %q", got)
	}
	if e, ok := walletExponent(map[string]any{"kind": "money"}); e != 0 || ok {
		t.Fatalf("no exponent: %v %v", e, ok)
	}
	d := &WalletDim{Kind: "num", Path: "p", Lo: 0, Hi: 100}
	if got := walletNumFact(d, []int{0}, nil, math.Inf(-1)); got != "any value" {
		t.Fatalf("an infinite action value is not shown: %q", got)
	}
	if got := walletNumFact(d, []int{0}, nil, 5.0); got != "any value (this action: 5)" {
		t.Fatalf("a finite action value: %q", got)
	}
}

func TestL5gWalletCatValueTextLength(t *testing.T) {
	d := &WalletDim{Kind: "cat", Path: "p", Values: []WalletOmegaValue{
		{Kind: "exact", Value: strings.Repeat("a", 64)}, {Kind: "prefix", Value: strings.Repeat("b", 65)}}}
	if got, err := walletCatValueText(d, 0); err != nil || got != "\""+strings.Repeat("a", 64)+"\"" {
		t.Fatalf("64 characters fit: %q %v", got, err)
	}
	if got, err := walletCatValueText(d, 1); err != nil || got != "anything starting with \""+strings.Repeat("b", 63)+"…\"" {
		t.Fatalf("65 characters are cut to 63 and an ellipsis: %q %v", got, err)
	}
}

func TestL5gWalletLowerFirst(t *testing.T) {
	for in, want := range map[string]string{"": "", "\nA": "\nA", "\rA": "\rA", "Hello": "hello", "A": "a", "A\nB": "a\nB", "a\nB": "a\nB"} {
		if got := walletLowerFirst(in); got != want {
			t.Fatalf("%q -> %q", in, got)
		}
	}
}

func l5gGoodCard() map[string]any {
	return map[string]any{
		"header": "H", "sentence": "S",
		"facts":   []any{map[string]any{"label": "L", "text": "T"}},
		"banners": []any{"B"}, "answers": []any{map[string]any{"label": "Yes"}},
	}
}

func TestL5gWalletCardText(t *testing.T) {
	c := l5gGoodCard()
	c["reason_label"] = "R"
	c["typed"] = map[string]any{"prompt": "P"}
	got, err := WalletCardText(c)
	if err != nil || got != "H\nR\nS\n- L: T\nB\nP\n[Yes]" {
		t.Fatalf("text %q %v", got, err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"header":   func(c map[string]any) { c["header"] = 1.0 },
		"reason":   func(c map[string]any) { c["reason_label"] = 1.0 },
		"sentence": func(c map[string]any) { c["sentence"] = 1.0 },
		"facts":    func(c map[string]any) { delete(c, "facts") },
		"fact":     func(c map[string]any) { c["facts"] = []any{map[string]any{"label": 1.0, "text": "T"}} },
		"fact2":    func(c map[string]any) { c["facts"] = []any{map[string]any{"label": "L", "text": 1.0}} },
		"banners":  func(c map[string]any) { delete(c, "banners") },
		"banner":   func(c map[string]any) { c["banners"] = []any{1.0} },
		"typed":    func(c map[string]any) { c["typed"] = map[string]any{"prompt": 1.0} },
		"answers":  func(c map[string]any) { delete(c, "answers") },
		"answer":   func(c map[string]any) { c["answers"] = []any{map[string]any{"label": 1.0}} },
	} {
		c := l5gGoodCard()
		c["reason_label"] = "R"
		c["typed"] = map[string]any{"prompt": "P"}
		mutate(c)
		if s, err := WalletCardText(c); err == nil || s != "" {
			t.Fatalf("%s: %q %v", name, s, err)
		}
	}
}

func TestL5gWalletCardDigestMatchesError(t *testing.T) {
	ok, err := WalletCardDigestMatches(map[string]any{"x": make(chan int)})
	if ok || err == nil {
		t.Fatalf("an unhashable card: %v %v", ok, err)
	}
}

func TestL5gWalletPartialError(t *testing.T) {
	num := map[string]any{"partial": []any{map[string]any{"path": "p", "kind": "num", "lo": 0.0, "hi": 10.0}}}
	if got, err := WalletPartialError(num, map[string]any{"path": "p", "upTo": 10.0}); err != nil || got != "upTo must be an integer in [0, 9]" {
		t.Fatalf("upTo at the top: %q %v", got, err)
	}
	if got, err := WalletPartialError(num, map[string]any{"path": "p", "upTo": 9.0}); err != nil || got != "" {
		t.Fatalf("upTo below the top: %q %v", got, err)
	}
	cat := map[string]any{"partial": []any{map[string]any{"path": "q", "kind": "cat", "options": []any{"a", "b"}}}}
	if got, err := WalletPartialError(cat, map[string]any{"path": "q", "notFor": []any{"a", "a", "b"}}); err != nil || got != "excluding every value is a \"No\"" {
		t.Fatalf("duplicates are counted once: %q %v", got, err)
	}
	if got, err := WalletPartialError(cat, map[string]any{"path": "q", "notFor": []any{"a"}}); err != nil || got != "" {
		t.Fatalf("one value: %q %v", got, err)
	}
}

func TestL5gWalletNormalizeTyped(t *testing.T) {
	if got, ok, err := WalletNormalizeTyped("abcz", "last4", nil); err != nil || !ok || got != "ABCZ" {
		t.Fatalf("z is a letter: %q %v %v", got, ok, err)
	}
	if got, ok, err := WalletNormalizeTyped("A1B5", "number", nil); err != nil || ok || got != "" {
		t.Fatalf("a letter-digit-letter prefix is not a currency code: %q %v %v", got, ok, err)
	}
	if got, ok, err := WalletNormalizeTyped("USD12", "number", nil); err != nil || !ok || got != "12" {
		t.Fatalf("currency code: %q %v %v", got, ok, err)
	}
	if _, ok, err := WalletNormalizeTyped("12", "number", map[string]any{"kind": "money"}); err == nil || ok || err.Error() != "Cannot convert NaN to a BigInt" {
		t.Fatalf("a money unit without exponent: %v %v", ok, err)
	}
}

func TestL5gWalletExpectedTypedError(t *testing.T) {
	card := map[string]any{"typed": map[string]any{"path": "p", "mode": "number"}}
	if s, ok, err := WalletExpectedTyped(card, map[string]any{}); err == nil || ok || s != "" {
		t.Fatalf("an action without values: %q %v %v", s, ok, err)
	}
}

func TestL5gWalletParseClarifyBounds(t *testing.T) {
	body := func(verb string, values map[string]any) map[string]any {
		return map[string]any{"reason": "other", "candidates": []any{map[string]any{"verb": verb, "values": values}}}
	}
	if r := WalletParseClarifyRequest(body(strings.Repeat("v", 128), map[string]any{})); r["ok"] != true {
		t.Fatalf("a 128 character verb: %v", r)
	}
	if r := WalletParseClarifyRequest(body(strings.Repeat("v", 129), map[string]any{})); r["ok"] != false || r["error"] != "candidates[0].verb must be a non-empty string" {
		t.Fatalf("a 129 character verb: %v", r)
	}
	vals := func(n int) map[string]any {
		m := map[string]any{}
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("action.params.p%d", i)] = "x"
		}
		return m
	}
	if r := WalletParseClarifyRequest(body("v", vals(64))); r["ok"] != true {
		t.Fatalf("64 values: %v", r)
	}
	if r := WalletParseClarifyRequest(body("v", vals(65))); r["ok"] != false || r["error"] != "candidates[0] has too many values" {
		t.Fatalf("65 values: %v", r)
	}
}
