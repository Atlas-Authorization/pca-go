package pca

import (
	"fmt"
	"testing"
)

func TestP3xAisTraitsRespectTheRegistry(t *testing.T) {
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "params": map[string]any{}, "traits": []any{}}
	rules := map[string]any{"rules": []any{map[string]any{"id": "SR-001", "match": map[string]any{"name_tokens": []any{"pay"}}, "adds": []any{"pca.destructive"}}}}
	for i, c := range []struct {
		reg  Registry
		want string
	}{
		{nil, "[pca.destructive]"},
		{Registry{"pca.destructive": TraitDef{}}, "[pca.destructive]"},
		{Registry{}, "[]"},
	} {
		res, err := ActionSuggestWithRules(d, rules, c.reg)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(res["traits"]); got != c.want {
			t.Errorf("case %d: traits %s, want %s", i, got, c.want)
		}
	}
}

func TestP3xAisApplyIgnoresANullRoleSuggestion(t *testing.T) {
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "traits": []any{}, "params": map[string]any{"p": map[string]any{"type": "string"}}}
	out, err := ActionApplySuggestion(d, map[string]any{"roles": map[string]any{"p": nil}}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out["params"].(map[string]any)["p"].(map[string]any)["role"]; has {
		t.Fatalf("a null role was written: %v", out["params"])
	}
	if added := l4bAisAdded(t, d, map[string]any{"roles": map[string]any{"p": nil}}); len(added["roles"].(map[string]any)) != 0 {
		t.Fatalf("added roles: %v", added["roles"])
	}
}

func TestP3xAisApplyNeverMutatesTheInputDef(t *testing.T) {
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "traits": []any{}, "params": map[string]any{"p": map[string]any{"type": "integer", "tags": []any{"a"}}}}
	before := fmt.Sprint(d["params"])
	out, err := ActionApplySuggestion(d, map[string]any{"roles": map[string]any{"p": "money.amount"}, "tags": map[string]any{"p": []any{"b"}}}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if after := fmt.Sprint(d["params"]); after != before {
		t.Fatalf("the input def changed: %s -> %s", before, after)
	}
	got := out["params"].(map[string]any)["p"].(map[string]any)
	if got["role"] != "money.amount" || fmt.Sprint(got["tags"]) != "[a b]" {
		t.Fatalf("applied param: %v", got)
	}
}

func TestP3xAisHttpBindingFeedsMethodsLocsAndTokens(t *testing.T) {
	f := l4cFacts(map[string]any{"http": map[string]any{"method": "post", "path": "/orders/{id}/items"}})
	if got := fmt.Sprint(f["methods"]); got != "[POST]" {
		t.Errorf("methods %s", got)
	}
	if got := fmt.Sprint(f["locs"]); got != "[/orders/{id}/items]" {
		t.Errorf("locs %s", got)
	}
	if got := fmt.Sprint(f["tokens"]); got != "[x | t | order item]" {
		t.Errorf("tokens %s", got)
	}
	if got := fmt.Sprint(f["strict"]); got != "[x | t]" {
		t.Errorf("strict %s", got)
	}
}

func TestP3xAisOpenapiWithoutMethodAddsNoMethod(t *testing.T) {
	f := l4cFacts(map[string]any{"openapi": map[string]any{"operationId": "x", "path": "/a"}})
	if ms := f["methods"].([]any); len(ms) != 0 {
		t.Fatalf("methods %q", ms)
	}
}

func TestP3xAisFactsCarryAParamRoleOnlyWhenSet(t *testing.T) {
	f := ActionSuggestFactsOf(map[string]any{"verb": "svc.x", "title": "T", "params": map[string]any{
		"amt":  map[string]any{"type": "integer", "role": "money.amount"},
		"memo": map[string]any{"type": "string"},
	}})
	ps := f["params"].([]any)
	if len(ps) != 2 {
		t.Fatalf("params %v", ps)
	}
	amt, memo := ps[0].(map[string]any), ps[1].(map[string]any)
	if amt["name"] != "amt" || amt["role"] != "money.amount" {
		t.Errorf("amt %v", amt)
	}
	if _, has := memo["role"]; has {
		t.Errorf("memo carries a role: %v", memo)
	}
}

func TestP3xAisRoleFitsByType(t *testing.T) {
	for _, c := range []struct {
		role, typ string
		want      bool
	}{
		{"time.start", "date", true},
		{"time.start", "datetime", true},
		{"time.start", "integer", true},
		{"time.start", "string", false},
		{"time.start", "boolean", false},
		{"money.amount", "integer", true},
		{"money.amount", "string", false},
		{"other.role", "string", true},
		{"other.role", "integer", false},
	} {
		if got := aisRoleFits(c.role, c.typ); got != c.want {
			t.Errorf("aisRoleFits(%q, %q) = %t, want %t", c.role, c.typ, got, c.want)
		}
	}
}

func TestP3xAisHasSeqNeverMatchesAnEmptyPattern(t *testing.T) {
	if aisHasSeq([]string{"a"}, nil) {
		t.Fatal("an empty pattern matched")
	}
	if !aisHasSeq([]string{"a", "b", "c"}, []string{"b", "c"}) || aisHasSeq([]string{"a", "b", "c"}, []string{"c", "b"}) {
		t.Fatal("sequence match")
	}
}

func TestP3xAisStemShortPluralsAndPastTense(t *testing.T) {
	for in, want := range map[string]string{"flies": "fly", "faced": "fac"} {
		if got := ActionSuggestStem(in); got != want {
			t.Errorf("stem(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestP3xAisMoneyMovingKeepsAnExistingIdempotencyParam(t *testing.T) {
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "traits": []any{}, "params": map[string]any{
		"idempotency_key": map[string]any{"type": "string", "max_len": jsNumber(10)},
	}}
	want := fmt.Sprint(d["params"].(map[string]any)["idempotency_key"])
	out, err := ActionApplySuggestion(d, map[string]any{"traits": []any{"pca.money_moving"}}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(out["params"].(map[string]any)["idempotency_key"]); got != want {
		t.Errorf("existing key param replaced: %s, want %s", got, want)
	}
	if got := fmt.Sprint(out["idempotency"]); got != "map[mode:key_param param:idempotency_key]" {
		t.Errorf("idempotency %s", got)
	}
	d2 := map[string]any{"verb": "svc.pay", "title": "Pay", "traits": []any{}, "params": map[string]any{}}
	out, err = ActionApplySuggestion(d2, map[string]any{"traits": []any{"pca.money_moving"}}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out["params"].(map[string]any)["idempotency_key"]; !has {
		t.Errorf("no key param added: %v", out["params"])
	}
}

func TestP3xAisApplyNormalisesASingleDeclaredTrait(t *testing.T) {
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "traits": []any{5.0}, "params": map[string]any{}}
	out, err := ActionApplySuggestion(d, map[string]any{}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%q", out["traits"]); got != `[""]` {
		t.Fatalf("traits %s", got)
	}
}

func TestP3xAisU16PrefixAsciiBeforeALoneLowSurrogate(t *testing.T) {
	if got := aisU16Prefix("a\xed\xb0\x80b", 2); got != "a\xed\xb0\x80" {
		t.Fatalf("got %q", got)
	}
}
