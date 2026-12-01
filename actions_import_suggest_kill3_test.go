package pca

import (
	"fmt"
	"strings"
	"testing"
)

func TestN1uAisDigestOfNonObjectIsEmptyAndCoded(t *testing.T) {
	d, err := ActionRulesDigest("x")
	ce, ok := err.(*CodedError)
	if d != "" || !ok || ce.Code != "bad_rules" {
		t.Fatalf("got %q %v", d, err)
	}
}

func TestN1uAisSignRefusesABadSeed(t *testing.T) {
	if s, err := ActionSignRules(l4bAisRules(nil), "k1", []byte{1, 2, 3}); err == nil || s != nil {
		t.Fatalf("short seed signed: %v %v", s, err)
	}
}

// a kid the pins cannot be compared with (an uncomparable value on both sides) panics inside the lookup; the verifier reports it.
func TestN1uAisVerifyRulesNeverPanics(t *testing.T) {
	sealed, err := ActionSealRules(l4bAisRules(nil))
	if err != nil {
		t.Fatal(err)
	}
	sealed["sig"] = map[string]any{"alg": "ed25519", "kid": []any{"k"}, "value": "AAAA"}
	r := ActionVerifyRules(sealed, []any{map[string]any{"kid": []any{"k"}, "pk": "AAAA"}})
	reason, _ := r["reason"].(string)
	if r["ok"] != false || !strings.HasPrefix(reason, "rules verification error: ") {
		t.Fatalf("got %v", r)
	}
}

func TestN1uAisU16PrefixTwoLowSurrogatesStayLone(t *testing.T) {
	two := "\xed\xb0\x80\xed\xb0\x80"
	if got := aisU16Prefix(two+"x", 2); got != two {
		t.Fatalf("got %q", got)
	}
}

func TestN1uAisOpenapiWithoutPathHasNoLocation(t *testing.T) {
	f := l4cFacts(map[string]any{"openapi": map[string]any{"operationId": "x"}})
	if got := fmt.Sprintf("%q", f["locs"]); got != "[]" {
		t.Fatalf("locs %s", got)
	}
}

func TestN1uAisGrpcBindingFeedsTokens(t *testing.T) {
	f := l4cFacts(map[string]any{"grpc": map[string]any{"service": "Billing", "method": "Refund"}})
	got := fmt.Sprint(f["tokens"])
	for _, w := range []string{ActionSuggestStem("billing"), ActionSuggestStem("refund")} {
		if !strings.Contains(got, w) {
			t.Errorf("tokens %v lack %q", f["tokens"], w)
		}
	}
}

func TestN1uAisTwoTagsOnOneParamBothSurvive(t *testing.T) {
	res := l4bAisSuggest(t, map[string]any{"card": map[string]any{"type": "string"}},
		map[string]any{"param_names": []any{"card"}}, "tag:pci", "tag:pii")
	tags, _ := res["tags"].(map[string]any)
	if len(tags) != 1 || fmt.Sprint(tags["card"]) != "[pci pii]" {
		t.Fatalf("tags: %v", res["tags"])
	}
}

func TestN1uAisApplySuggestionRoleOnlyOnAParamThatFitsAndHasNone(t *testing.T) {
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "traits": []any{}, "params": map[string]any{
		"has":  map[string]any{"type": "integer", "role": "money.fee"},
		"str":  map[string]any{"type": "string"},
		"free": map[string]any{"type": "integer"},
	}}
	s := map[string]any{"roles": map[string]any{"has": "money.amount", "str": "money.amount", "free": "money.amount"}}
	out, err := ActionApplySuggestion(d, s, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	ps := out["params"].(map[string]any)
	role := func(n string) any { return ps[n].(map[string]any)["role"] }
	if role("has") != "money.fee" || role("str") != nil || role("free") != "money.amount" {
		t.Fatalf("roles: has %v str %v free %v", role("has"), role("str"), role("free"))
	}
	added := l4bAisAdded(t, d, s)
	if r, _ := added["roles"].(map[string]any); len(r) != 1 || r["free"] != "money.amount" {
		t.Fatalf("added roles: %v", added["roles"])
	}
}
