package pca

import "testing"

func TestP4xIxVerbReversibilityPartialDomainNeedsTheDefault(t *testing.T) {
	// "b" has no mapped outcome, so the default (irreversible) is a possible outcome
	got := ixVerbReversibility(n7yIxRevByParam("string", []any{"a", "b"}, map[string]any{"a": "reversible"}))
	if got != "irreversible" {
		t.Errorf("got %q", got)
	}
}

func TestP4xIxCanonValueRefusesAnUnencodableValue(t *testing.T) {
	defer func() {
		if _, ok := recover().(ixThrow); !ok {
			t.Fatal("want an ixThrow")
		}
	}()
	ixCanonValue(map[string]any{"type": "array"}, make(chan int))
	t.Fatal("no throw")
}

func p4xSchemaOmega(verbs []any, policies []any) []any {
	o := map[string]any{"schema": map[string]any{"verbs": verbs}, "policies": policies}
	return ixL(ixM(ixDeriveOmegaFromSchema(o)["omega"])["verbs"])
}

func TestP4xIxDeriveOmegaFirstDeclarationOfAVerbWins(t *testing.T) {
	first := map[string]any{"verb": "v", "kind": "write", "params": map[string]any{
		"action.params.n": map[string]any{"type": "integer", "sensitivity": "material", "semantic": "x.y"}}}
	second := map[string]any{"verb": "v", "kind": "write", "params": map[string]any{}}
	vs := p4xSchemaOmega([]any{first, second}, []any{})
	if len(vs) != 1 {
		t.Fatalf("verbs %v", vs)
	}
	if dims := ixL(ixM(vs[0])["dims"]); len(dims) != 1 {
		t.Errorf("the first declaration decides: %v", dims)
	}
}

func TestP4xIxDeriveOmegaKeepsPolicyDimsOutsideTheParams(t *testing.T) {
	pol := map[string]any{"predicates": []any{map[string]any{"verb": "v", "resource": "*",
		"where": []any{map[string]any{"field": "env.tier", "op": "eq", "value": "gold"}}}}, "caveats": []any{}}
	decl := map[string]any{"verb": "v", "kind": "write", "params": map[string]any{}}
	vs := p4xSchemaOmega([]any{decl}, []any{pol})
	if len(vs) != 1 {
		t.Fatalf("verbs %v", vs)
	}
	dims := ixL(ixM(vs[0])["dims"])
	if len(dims) != 1 || ixM(dims[0])["path"] != "env.tier" {
		t.Errorf("the policy's own dimension is kept: %v", dims)
	}
}

func TestP4xIxDeriveOmegaDomainWithoutLoFollowsTheLowestCut(t *testing.T) {
	d := n7yIxIntDim(t, map[string]any{"action.params.n": []any{-5.0}}, map[string]any{"action.params.n": map[string]any{"hi": 20.0}})
	if d["lo"] != -6.0 || d["hi"] != 20.0 {
		t.Errorf("dim %v", d)
	}
}
