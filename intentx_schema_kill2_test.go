package pca

import "testing"

func TestL6DeriveOmegaEqualDimPathsKeepParamOrder(t *testing.T) {
	// the boolean param projects onto env.canon.x, the same path the string param has; the stable sort keeps declaration order
	o := map[string]any{
		"schema": map[string]any{"verbs": []any{map[string]any{"verb": "v", "kind": "write", "params": map[string]any{
			"action.params.x": map[string]any{"type": "boolean", "sensitivity": "material", "semantic": "a.b"},
			"env.canon.x":     map[string]any{"type": "string", "values": []any{"zz"}, "sensitivity": "material", "semantic": "a.b"}}}}},
		"policies": []any{},
	}
	out := ixDeriveOmegaFromSchema(o)
	vs := ixL(ixM(out["omega"])["verbs"])
	if len(vs) != 1 {
		t.Fatalf("verbs %v", vs)
	}
	dims := ixL(ixM(vs[0])["dims"])
	if len(dims) != 2 {
		t.Fatalf("dims %v", dims)
	}
	first, second := ixL(ixM(dims[0])["values"]), ixL(ixM(dims[1])["values"])
	if len(first) != 3 || ixM(first[0])["value"] != "false" {
		t.Fatalf("first %v", first)
	}
	if len(second) != 2 || ixM(second[0])["value"] != "zz" {
		t.Fatalf("second %v", second)
	}
}
