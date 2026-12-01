package pca

import (
	"math"
	"testing"
)

func TestL6VerbReversibilityDefaultOnlyItem(t *testing.T) {
	v := map[string]any{"reversibility_by": map[string]any{"param": "p", "map": map[string]any{}},
		"params": map[string]any{"p": map[string]any{"type": "string"}}}
	if got := ixVerbReversibility(v); got != "irreversible" {
		t.Fatalf("got %q", got)
	}
	v["reversibility_by"].(map[string]any)["default"] = "rate_limited"
	if got := ixVerbReversibility(v); got != "rate_limited" {
		t.Fatalf("got %q", got)
	}
}

func TestL6CanonValueSetElementMustBeAString(t *testing.T) {
	defer func() {
		th, ok := recover().(ixThrow)
		if !ok || th.msg != "set element is not a string" {
			t.Fatalf("recovered %#v", th)
		}
	}()
	ixCanonValue(map[string]any{"type": "set"}, []any{"a", 1.0})
	t.Fatal("no throw")
}

func TestL6IsSafeIntNum(t *testing.T) {
	for _, c := range []struct {
		in   any
		want bool
	}{{5.0, true}, {-5.0, true}, {0.0, true}, {9007199254740991.0, true}, {-9007199254740991.0, true},
		{9007199254740992.0, false}, {1.5, false}, {math.NaN(), false}, {math.Inf(1), false}, {"5", false}, {nil, false}} {
		if got := ixIsSafeIntNum(c.in); got != c.want {
			t.Fatalf("%v: got %v", c.in, got)
		}
	}
}

func TestL6DeriveOmegaDomainWithoutHiKeepsTheDefaultCeiling(t *testing.T) {
	o := map[string]any{
		"schema": map[string]any{"verbs": []any{map[string]any{"verb": "v", "kind": "write", "params": map[string]any{
			"action.params.n": map[string]any{"type": "integer", "sensitivity": "material", "semantic": "x.y"}}}}},
		"policies": []any{},
		"domains":  map[string]any{"action.params.n": map[string]any{"lo": 0.0}},
	}
	out := ixDeriveOmegaFromSchema(o)
	vs := ixL(ixM(out["omega"])["verbs"])
	if len(vs) != 1 {
		t.Fatalf("verbs %v", vs)
	}
	dims := ixL(ixM(vs[0])["dims"])
	if len(dims) != 1 {
		t.Fatalf("dims %v", dims)
	}
	d := ixM(dims[0])
	if d["lo"] != 0.0 || d["hi"] != 10.0 || d["dist"] != "loguniform" {
		t.Fatalf("dim %v", d)
	}
}
