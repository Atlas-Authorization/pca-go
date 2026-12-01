package pca

import (
	"strings"
	"testing"
)

// Mutation kills for wallet_card.go (round 5).

func TestP2xWalletCleanTextNegativeMax(t *testing.T) {
	for _, max := range []int{-1, -5} {
		if got, err := WalletCleanText("ab", max); err != nil || got != "…" {
			t.Fatalf("max %d: %q %v", max, got, err)
		}
	}
}

func TestP2xWalletExponentNaNAndNonMap(t *testing.T) {
	if e, ok := walletExponent(map[string]any{"exponent": "x"}); e != 0 || ok {
		t.Fatalf("a non-numeric exponent is NaN: %v %v", e, ok)
	}
	if e, ok := walletExponent(nil); e != 0 || !ok {
		t.Fatalf("a non-object unit reads null, which is 0: %v %v", e, ok)
	}
}

func TestP2xWalletRenderCardOptionalMembers(t *testing.T) {
	c := n8xCard(t, n8xInput("https://shop.example", "Shop"))
	if v, has := c["friction"]; has {
		t.Fatalf("a card with no friction carries none: %v", v)
	}
	inp := n8xInput("https://shop.example", "Shop")
	inp["locale"] = nil
	c = n8xCard(t, inp)
	if c["locale"] != "en" {
		t.Fatalf("a null locale is the default: %v", c["locale"])
	}
	inp = n8xInput("https://shop.example", "Shop")
	inp["kind"] = "clarification"
	inp["reason"] = WalletClarifyReasons[0]
	c = n8xCard(t, inp)
	if c["reason_label"] != WalletReasonLabels[WalletClarifyReasons[0]] {
		t.Fatalf("the first reason is valid: %v", c["reason_label"])
	}
}

func TestP2xWalletRenderCardUncatalogedVerbIsCleanedTo64(t *testing.T) {
	verb := strings.Repeat("v", 65)
	om := &WalletOmega{Verbs: []WalletVerb{{Verb: verb, Reversibility: "reversible", Weight: 1, Dims: []WalletDim{
		{Kind: "num", Path: "amount", Lo: 0, Hi: 10, Cuts: []float64{5}}}}}}
	inp := map[string]any{
		"verb":   verb,
		"coords": map[string]any{"amount": []any{0.0, 1.0}},
		"site":   map[string]any{"origin": "https://shop.example", "name": "Shop"},
	}
	res, err := WalletRenderCard(om, inp, nil)
	if err != nil || res["ok"] != true {
		t.Fatalf("%v %v", res, err)
	}
	card, _ := res["card"].(map[string]any)
	want := "Allow the action \"" + strings.Repeat("v", 63) + "…\" on Shop, that can be undone, with:"
	if card["sentence"] != want {
		t.Fatalf("sentence %q", card["sentence"])
	}
}

func TestP2xWalletRenderCardOriginErrorComesFirst(t *testing.T) {
	inp := n8xInput("x", "")
	inp["site"] = map[string]any{"origin": 5.0, "name": ""}
	inp["action"] = map[string]any{"verb": "pay"}
	res, err := WalletRenderCard(n8xOmega(), inp, nil)
	if err == nil || res != nil || err.Error() != "s.replace is not a function" {
		t.Fatalf("%v %v", res, err)
	}
}

func TestP2xWalletTypedTargetFirstMoneyWins(t *testing.T) {
	nums := &WalletVerb{Verb: "v", Dims: []WalletDim{{Kind: "num", Path: "a", Lo: 0, Hi: 10}, {Kind: "num", Path: "b", Lo: 0, Hi: 10}}}
	act := map[string]any{"values": map[string]any{"a": 1.0, "b": 2.0}}
	units := map[string]any{"a": map[string]any{"kind": "money"}, "b": map[string]any{"kind": "money"}}
	if got, err := walletTypedTarget(nums, act, units); err != nil || got["path"] != "a" {
		t.Fatalf("the first money dimension: %v %v", got, err)
	}
}

func TestP2xWalletPartialErrorExceptEveryValueMustBeInRange(t *testing.T) {
	num := map[string]any{"partial": []any{map[string]any{"path": "p", "kind": "num", "lo": 0.0, "hi": 10.0}}}
	if s, err := WalletPartialError(num, map[string]any{"path": "p", "except": []any{1.0, 99.0}}); err != nil || s != "except values must be integers in [0, 10]" {
		t.Fatalf("one out-of-range value spoils the list: %q %v", s, err)
	}
	if s, err := WalletPartialError(num, map[string]any{"path": "p", "except": []any{1.0, 2.0}}); err != nil || s != "" {
		t.Fatalf("in-range values: %q %v", s, err)
	}
}

func TestP2xWalletExpectedTypedNoTyped(t *testing.T) {
	if s, ok, err := WalletExpectedTyped(map[string]any{}, map[string]any{}); s != "" || ok || err != nil {
		t.Fatalf("%q %v %v", s, ok, err)
	}
}

func TestP2xWalletNormalizeTypedCurrencyPrefixNeedsThreeLetters(t *testing.T) {
	for _, in := range []string{"ab", "AB12"} {
		if s, ok, err := WalletNormalizeTyped(in, "number", nil); s != "" || ok || err != nil {
			t.Fatalf("%q: %q %v %v", in, s, ok, err)
		}
	}
}

func p2xTwoVerbOmega() *WalletOmega {
	dims := func() []WalletDim {
		return []WalletDim{{Kind: "cat", Path: "c", Values: []WalletOmegaValue{{"exact", "a"}, {"exact", "b"}}}}
	}
	return &WalletOmega{Verbs: []WalletVerb{
		{Verb: "v1", Reversibility: "reversible", Weight: 1, Dims: dims()},
		{Verb: "v2", Reversibility: "reversible", Weight: 1, Dims: dims()},
	}}
}

func p2xCandFor(verb, v string) any {
	return map[string]any{"verb": verb, "values": map[string]any{"c": v}}
}

func TestP2xWalletPlanFullTieAcrossVerbsKeepsFirst(t *testing.T) {
	half := func() float64 { return 0.5 }
	in := WalletPlanInput{Omega: p2xTwoVerbOmega(), View: n8xView(half),
		Candidates: []any{p2xCandFor("v1", "a"), p2xCandFor("v2", "a")}, EtaPos: 0.1, EtaNeg: 0.1}
	ask := n8xAsk(t, in)
	if ask["verb"] != "v1" || jsF(ask["index"]) != 0 {
		t.Fatalf("equal gain, weight and flat index: the first stays: %v", ask)
	}
}

func TestP2xWalletPlanRepeatedCellDoesNotStopTheScan(t *testing.T) {
	calls := 0
	p := func() float64 {
		calls++
		if calls <= 2 {
			return 0.3
		}
		return 0.5
	}
	in := WalletPlanInput{Omega: n8xPlanOm(), View: n8xView(p), Candidates: []any{n8xCand("a"), n8xCand("a"), n8xCand("b")}, EtaPos: 0.1, EtaNeg: 0.1}
	ask := n8xAsk(t, in)
	if jsF(ask["index"]) != 2 || ask["p"] != 0.5 {
		t.Fatalf("a later, better cell wins after a repeat: %v", ask)
	}
}

func TestP2xWalletPlanCellOfActionErrorIsReturned(t *testing.T) {
	half := func() float64 { return 0.5 }
	in := WalletPlanInput{Omega: n8xPlanOm(), View: n8xView(half),
		Candidates: []any{map[string]any{"verb": "v", "values": 5.0}}, EtaPos: 0.1, EtaNeg: 0.1}
	res, err := WalletPlanClarification(in)
	if err == nil || res != nil || err.Error() != "Cannot use 'in' operator" {
		t.Fatalf("%v %v", res, err)
	}
}
