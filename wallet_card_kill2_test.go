package pca

import (
	"math"
	"strings"
	"testing"
)

// More mutation kills for wallet_card.go.

func n8xOmega() *WalletOmega {
	return &WalletOmega{Verbs: []WalletVerb{{Verb: "pay", Reversibility: "reversible", Weight: 1, Dims: []WalletDim{
		{Kind: "num", Path: "env.prov.n", Lo: 0, Hi: 10},
		{Kind: "cat", Path: "env.prov.src", Values: []WalletOmegaValue{{"exact", "web"}}},
		{Kind: "num", Path: "amount", Lo: 0, Hi: 10, Cuts: []float64{5}},
	}}}}
}

func n8xInput(origin, name string) map[string]any {
	return map[string]any{
		"verb": "pay",
		"coords": map[string]any{
			"env.prov.n": []any{0.0, 0.0}, "env.prov.src": []any{"web"}, "amount": []any{0.0, 1.0},
		},
		"site": map[string]any{"origin": origin, "name": name},
	}
}

func n8xCard(t *testing.T, inp map[string]any) map[string]any {
	t.Helper()
	res, err := WalletRenderCard(n8xOmega(), inp, nil)
	if err != nil || res["ok"] != true {
		t.Fatalf("render: %v %v", res, err)
	}
	c, _ := res["card"].(map[string]any)
	if c == nil {
		t.Fatalf("no card: %v", res)
	}
	return c
}

func TestN8xWalletRenderProvenanceDimsAreSkippedNotFatal(t *testing.T) {
	c := n8xCard(t, n8xInput("https://shop.example", "Shop"))
	banners, _ := c["banners"].([]any)
	facts, _ := c["facts"].([]any)
	if len(banners) != 1 {
		t.Fatalf("one banner for the web-provenance dimension: %v", banners)
	}
	if b, _ := banners[0].(string); !strings.HasPrefix(b, "This ") || !strings.HasSuffix(b, " was suggested by content on a web page, not by you.") {
		t.Fatalf("banner %q", banners[0])
	}
	if len(facts) != 1 {
		t.Fatalf("the dimensions after the provenance ones still become facts: %v", facts)
	}
	if f, _ := facts[0].(map[string]any); f["key"] != "amount" {
		t.Fatalf("fact %v", facts[0])
	}
	if _, has := c["kind"]; has {
		t.Fatalf("a card with no kind carries none: %v", c["kind"])
	}
}

func TestN8xWalletRenderSiteTextLimits(t *testing.T) {
	site := func(c map[string]any) map[string]any { s, _ := c["site"].(map[string]any); return s }
	o64 := strings.Repeat("o", 64)
	if got := site(n8xCard(t, n8xInput(o64, "")))["name"]; got != o64 {
		t.Fatalf("a 64 character origin fits as the name: %v", got)
	}
	o65 := strings.Repeat("o", 65)
	if got := site(n8xCard(t, n8xInput(o65, "")))["name"]; got != strings.Repeat("o", 63)+"…" {
		t.Fatalf("a 65 character origin is cut to 63 and an ellipsis: %v", got)
	}
	o256 := strings.Repeat("o", 256)
	if got := site(n8xCard(t, n8xInput(o256, "S")))["origin"]; got != o256 {
		t.Fatalf("a 256 character origin fits: %v", got)
	}
	if got := site(n8xCard(t, n8xInput(strings.Repeat("o", 257), "S")))["origin"]; got != strings.Repeat("o", 255)+"…" {
		t.Fatalf("a 257 character origin is cut: %v", got)
	}
}

func TestN8xWalletRenderErrors(t *testing.T) {
	inp := n8xInput("https://shop.example", "Shop")
	delete(inp, "site")
	if r, err := WalletRenderCard(n8xOmega(), inp, nil); err == nil || r != nil || err.Error() != "Cannot read properties of undefined" {
		t.Fatalf("a missing site: %v %v", r, err)
	}
	inp = n8xInput("https://shop.example", "Shop")
	inp["action"] = map[string]any{"verb": "pay"}
	if r, err := WalletRenderCard(n8xOmega(), inp, nil); err == nil || r != nil || err.Error() != "Cannot read properties of undefined" {
		t.Fatalf("an action without values: %v %v", r, err)
	}
	inp = n8xInput("https://shop.example", "Shop")
	inp["friction"] = make(chan int)
	if r, err := WalletRenderCard(n8xOmega(), inp, nil); err == nil || r != nil {
		t.Fatalf("a card body that cannot be hashed is an error: %v %v", r, err)
	}
}

func TestN8xWalletTypedTarget(t *testing.T) {
	catOnly := &WalletVerb{Verb: "v", Dims: []WalletDim{{Kind: "cat", Path: "c", Values: []WalletOmegaValue{{"exact", "abcd"}}}}}
	if got, err := walletTypedTarget(catOnly, map[string]any{"values": map[string]any{"c": 5.0}}, nil); err != nil || got != nil {
		t.Fatalf("a number under a categorical dimension is not a numeric target: %v %v", got, err)
	}
	if got, err := walletTypedTarget(catOnly, map[string]any{"values": map[string]any{"c": "wxyz"}}, nil); err != nil || got["mode"] != "last4" || got["path"] != "c" {
		t.Fatalf("last4 target: %v %v", got, err)
	}
	if got, err := walletTypedTarget(catOnly, map[string]any{"verb": "v"}, nil); err == nil || got != nil || err.Error() != "Cannot read properties of undefined" {
		t.Fatalf("an action without values: %v %v", got, err)
	}
	nums := &WalletVerb{Verb: "v", Dims: []WalletDim{{Kind: "num", Path: "a", Lo: 0, Hi: 10}, {Kind: "num", Path: "b", Lo: 0, Hi: 10}}}
	act := map[string]any{"values": map[string]any{"a": 1.0, "b": 2.0}}
	if got, err := walletTypedTarget(nums, act, nil); err != nil || got["path"] != "a" || got["mode"] != "number" {
		t.Fatalf("the first number: %v %v", got, err)
	}
	if got, err := walletTypedTarget(nums, act, map[string]any{"b": map[string]any{"kind": "money"}}); err != nil || got["path"] != "b" {
		t.Fatalf("a money number is preferred: %v %v", got, err)
	}
}

func TestN8xWalletValuesGet(t *testing.T) {
	for _, a := range []map[string]any{{}, {"values": nil}} {
		if v, err := walletValuesGet(a, "p"); err == nil || v != nil || err.Error() != "Cannot read properties of undefined" {
			t.Fatalf("%v: %v %v", a, v, err)
		}
	}
	if v, err := walletValuesGet(map[string]any{"values": "x"}, "p"); err != nil || v != nil {
		t.Fatalf("a non-object has no members: %v %v", v, err)
	}
}

func TestN8xWalletCleanTextCap(t *testing.T) {
	for _, c := range []struct {
		max  int
		want string
	}{{0, "ab…"}, {1, "…"}, {2, "a…"}, {3, "abc"}} {
		if got, err := WalletCleanText("abc", c.max); err != nil || got != c.want {
			t.Fatalf("max %d: %q %v", c.max, got, err)
		}
	}
}

func TestN8xWalletLast4Boundaries(t *testing.T) {
	for in, want := range map[string]string{"a": "A", "A": "A", "z": "Z", "Z": "Z", "0": "0", "9": "9", "a-0": "A0", "xyZ09!": "YZ09", "@[`{": ""} {
		if got := WalletLast4(in); got != want {
			t.Fatalf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestN8xWalletPartialErrorExceptAndNotFor(t *testing.T) {
	num := map[string]any{"partial": []any{map[string]any{"path": "p", "kind": "num", "lo": 0.0, "hi": 10.0}}}
	if s, err := WalletPartialError(num, map[string]any{"path": "p", "except": nil}); err == nil || s != "" || err.Error() != "Cannot read properties of null" {
		t.Fatalf("null except: %q %v", s, err)
	}
	if s, err := WalletPartialError(num, map[string]any{"path": "p", "except": "abc"}); err == nil || s != "" || err.Error() != "p.except.every is not a function" {
		t.Fatalf("string except: %q %v", s, err)
	}
	if s, err := WalletPartialError(num, map[string]any{"path": "p", "except": ""}); err != nil || s != "except values must be integers in [0, 10]" {
		t.Fatalf("empty string except: %q %v", s, err)
	}
	cat := func(options ...any) map[string]any {
		return map[string]any{"partial": []any{map[string]any{"path": "q", "kind": "cat", "options": options}}}
	}
	if s, err := WalletPartialError(cat("a", "b", "c"), map[string]any{"path": "q", "notFor": "ab"}); err != nil || s != "" {
		t.Fatalf("a string is a list of characters: %q %v", s, err)
	}
	if s, err := WalletPartialError(cat("a", "b", "c"), map[string]any{"path": "q", "notFor": "abc"}); err != nil || s != "excluding every value is a \"No\"" {
		t.Fatalf("every character: %q %v", s, err)
	}
	if s, err := WalletPartialError(cat("a", "b", "c"), map[string]any{"path": "q", "notFor": 5.0}); err == nil || s != "" || err.Error() != "object is not iterable" {
		t.Fatalf("a number is not iterable: %q %v", s, err)
	}
	const msg = "notFor must name values shown on the card"
	if s, err := WalletPartialError(cat("", "a"), map[string]any{"path": "q", "notFor": []any{1.0}}); err != nil || s != msg {
		t.Fatalf("a non-string entry is never a shown value: %q %v", s, err)
	}
	if s, err := WalletPartialError(cat("a", "b", "c"), map[string]any{"path": "q", "notFor": []any{"a", 1.0}}); err != nil || s != msg {
		t.Fatalf("one non-string entry spoils the list: %q %v", s, err)
	}
}

func TestN8xWalletNormalizeTypedFailureStrings(t *testing.T) {
	for _, c := range []struct{ in, mode string }{{"abc", "last4"}, {"ab-cd-e", "last4"}, {"12.5", "number"}, {"x", "number"}} {
		if s, ok, err := WalletNormalizeTyped(c.in, c.mode, nil); s != "" || ok || err != nil {
			t.Fatalf("%q %s: %q %v %v", c.in, c.mode, s, ok, err)
		}
	}
	if s, ok, err := WalletNormalizeTyped("12", "number", map[string]any{"kind": "money"}); s != "" || ok || err == nil || err.Error() != "Cannot convert NaN to a BigInt" {
		t.Fatalf("%q %v %v", s, ok, err)
	}
}

func TestN8xWalletParseClarifyFirstReason(t *testing.T) {
	body := map[string]any{"reason": WalletClarifyReasons[0], "candidates": []any{map[string]any{"verb": "v", "values": map[string]any{}}}}
	if r := WalletParseClarifyRequest(body); r["ok"] != true {
		t.Fatalf("the first reason is valid: %v", r)
	}
}

func n8xPlanOm() *WalletOmega {
	return &WalletOmega{Verbs: []WalletVerb{{Verb: "v", Reversibility: "reversible", Weight: 1, Dims: []WalletDim{
		{Kind: "cat", Path: "c", Values: []WalletOmegaValue{{"exact", "a"}, {"exact", "b"}}}}}}}
}

func n8xCand(v string) any {
	return map[string]any{"verb": "v", "values": map[string]any{"c": v}}
}

func n8xView(p func() float64) WalletView {
	return WalletView{
		P:              func(string, []int) float64 { return p() },
		Vetoed:         func(string, []int) bool { return false },
		OutsideCeiling: func(string, []int) bool { return false },
		Confirmed:      func() []WalletCellRef { return nil },
	}
}

func n8xAsk(t *testing.T, in WalletPlanInput) map[string]any {
	t.Helper()
	res, err := WalletPlanClarification(in)
	if err != nil {
		t.Fatal(err)
	}
	ask, _ := res["ask"].(map[string]any)
	if ask == nil {
		t.Fatalf("no cell worth asking: %v", res)
	}
	return ask
}

func TestN8xWalletPlanTieBreaksAndHarm(t *testing.T) {
	half := func() float64 { return 0.5 }
	in := WalletPlanInput{Omega: n8xPlanOm(), View: n8xView(half), Candidates: []any{n8xCand("a"), n8xCand("b")}, EtaPos: 0.1, EtaNeg: 0.1}
	if got := jsF(n8xAsk(t, in)["index"]); got != 0 {
		t.Fatalf("equal gain and weight: the lower flat index stays: %v", got)
	}
	in.Harm = &WalletHarm{
		Verb: func(*WalletVerb) float64 { return 1 },
		Dim: func(d *WalletDim, x any) float64 {
			if s, _ := x.(string); s == "b" {
				return 5
			}
			return 1
		},
	}
	if got := jsF(n8xAsk(t, in)["index"]); got != 1 {
		t.Fatalf("a supplied harm model weighs the cells: %v", got)
	}
}

func TestN8xWalletPlanSameCellCountedOnce(t *testing.T) {
	calls := 0
	p := func() float64 {
		calls++
		if calls == 1 {
			return 0.3
		}
		return 0.5
	}
	in := WalletPlanInput{Omega: n8xPlanOm(), View: n8xView(p), Candidates: []any{n8xCand("a"), n8xCand("a")}, EtaPos: 0.1, EtaNeg: 0.1}
	ask := n8xAsk(t, in)
	if jsF(ask["index"]) != 0 || ask["p"] != 0.3 || math.IsNaN(jsF(ask["ig"])) {
		t.Fatalf("a repeated cell is considered once: %v", ask)
	}
}
