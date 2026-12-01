package pca

import (
	"strings"
	"testing"
)

func TestKillReversibilityOfIgnoresNonIntegerParamValues(t *testing.T) {
	v := map[string]any{"reversibility_by": map[string]any{"param": "action.params.n", "default": "irreversible",
		"map": map[string]any{"1.5": "reversible", "NaN": "reversible", "2": "reversible"}}}
	if got := ReversibilityOf(v, map[string]any{"n": 1.5}); got != "irreversible" {
		t.Fatalf("a fractional value is not a key: %s", got)
	}
	if got := ReversibilityOf(v, map[string]any{"n": nil}); got != "irreversible" {
		t.Fatalf("a null value is not a key: %s", got)
	}
	if got := ReversibilityOf(v, map[string]any{"n": 2.0}); got != "reversible" {
		t.Fatalf("an integer value is a key: %s", got)
	}
}

func TestKillActionSchemaKeyOfAcceptsAKid(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	e, err := ActionSchemaKeyOf("site-key-1", kp, nil)
	if err != nil || e["kid"] != "site-key-1" || e["alg"] != "ed25519" || e["pk"] != kp.Public {
		t.Fatalf("%v %v", e, err)
	}
	if _, err := ActionSchemaKeyOf("", kp, nil); err == nil {
		t.Fatal("an empty kid must be refused")
	}
}

func killDraft(t *testing.T, paths map[string]any) map[string]any {
	t.Helper()
	res, err := DraftSchemaFromOpenApi(map[string]any{"paths": paths}, map[string]any{"site": "s", "aud": "a", "version": "1"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestKillDraftNamesATruncatedUnresolvedReference(t *testing.T) {
	ref := "#/" + strings.Repeat("a", 130)
	res := killDraft(t, map[string]any{"/a": map[string]any{"post": map[string]any{"operationId": "op1", "requestBody": map[string]any{"$ref": ref}}}})
	want := "reference '" + ref[:120] + "' is not a local reference that resolves"
	found := false
	for _, n := range res["todo"].([]any) {
		if n == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("todo %v lacks %q", res["todo"], want)
	}
}

func TestKillDraftRefusesAParameterDescriptionThatCannotBeSliced(t *testing.T) {
	op := map[string]any{"operationId": "op1", "parameters": []any{map[string]any{"name": "q", "in": "query", "schema": map[string]any{"type": "string", "description": true}}}}
	if _, err := DraftSchemaFromOpenApi(map[string]any{"paths": map[string]any{"/a": map[string]any{"get": op}}}, map[string]any{}); err == nil {
		t.Fatal("a truthy non-string description must fail like the reference")
	}
}

func TestKillDraftSkipsOnlyTheNamelessParameter(t *testing.T) {
	op := map[string]any{"operationId": "op1", "parameters": []any{
		map[string]any{"in": "query"},
		map[string]any{"name": "q", "in": "query", "schema": map[string]any{"type": "string"}}}}
	res := killDraft(t, map[string]any{"/a": map[string]any{"get": op}})
	verbs := res["schema"].(map[string]any)["verbs"].([]any)
	params := verbs[0].(map[string]any)["params"].(map[string]any)
	if _, ok := params["action.params.q"]; !ok {
		t.Fatalf("the parameter after a nameless one was dropped: %v", params)
	}
}

func TestKillDraftKeepsDuplicateVerbsInDeclaredOrder(t *testing.T) {
	mk := func(id string) map[string]any {
		return map[string]any{"get": map[string]any{"operationId": id, "x-pca-verb": "same.verb"}}
	}
	res := killDraft(t, map[string]any{"/a": mk("one"), "/b": mk("two")})
	verbs := res["schema"].(map[string]any)["verbs"].([]any)
	if len(verbs) != 2 {
		t.Fatalf("%v", verbs)
	}
	first := verbs[0].(map[string]any)["openapi"].(map[string]any)["operationId"]
	if first != "one" {
		t.Fatalf("equal verbs must keep their order, got %v first", first)
	}
}
