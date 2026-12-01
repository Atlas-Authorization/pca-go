package pca

import (
	"reflect"
	"testing"
)

// n7yIxIntDim derives the outcome space of one write verb with one integer parameter and returns that parameter's dimension.
func n7yIxIntDim(t *testing.T, confirmed, domains map[string]any) map[string]any {
	t.Helper()
	o := map[string]any{
		"schema": map[string]any{"verbs": []any{map[string]any{"verb": "v", "kind": "write", "params": map[string]any{
			"action.params.n": map[string]any{"type": "integer", "sensitivity": "material", "semantic": "x.y"}}}}},
		"policies":  []any{},
		"confirmed": confirmed,
		"domains":   domains,
	}
	vs := ixL(ixM(ixDeriveOmegaFromSchema(o)["omega"])["verbs"])
	if len(vs) != 1 {
		t.Fatalf("verbs %v", vs)
	}
	dims := ixL(ixM(vs[0])["dims"])
	if len(dims) != 1 {
		t.Fatalf("dims %v", dims)
	}
	return ixM(dims[0])
}

// With no declared bounds the lower bound sits one below the lowest cut, or at zero when every cut is positive.
func TestN7yIxDeriveOmegaLowerBoundFollowsTheLowestCut(t *testing.T) {
	d := n7yIxIntDim(t, map[string]any{"action.params.n": []any{-5.0}}, nil)
	if d["lo"] != -6.0 || d["hi"] != 10.0 || d["dist"] != "uniform" || !reflect.DeepEqual(d["cuts"], []any{-5.0}) {
		t.Fatalf("dim %v", d)
	}
	d = n7yIxIntDim(t, map[string]any{"action.params.n": []any{4.0}}, nil)
	if d["lo"] != 0.0 || d["dist"] != "loguniform" || !reflect.DeepEqual(d["cuts"], []any{4.0}) {
		t.Fatalf("dim %v", d)
	}
}

// The default upper bound is the largest of 10, twice the top cut and the top cut plus 10.
func TestN7yIxDeriveOmegaDefaultUpperBound(t *testing.T) {
	for _, c := range []struct{ cut, hi float64 }{{-5, 10}, {5, 15}, {20, 40}} {
		d := n7yIxIntDim(t, map[string]any{"action.params.n": []any{c.cut}}, nil)
		if d["hi"] != c.hi {
			t.Fatalf("cut %v: hi %v want %v", c.cut, d["hi"], c.hi)
		}
	}
}

// A cut exactly on either bound of the domain is kept.
func TestN7yIxDeriveOmegaCutsOnTheDomainBoundsAreKept(t *testing.T) {
	d := n7yIxIntDim(t, map[string]any{"action.params.n": []any{3.0, 7.0, 2.0, 8.0}},
		map[string]any{"action.params.n": map[string]any{"lo": 3.0, "hi": 7.0}})
	if !reflect.DeepEqual(d["cuts"], []any{3.0, 7.0}) {
		t.Fatalf("cuts %v", d["cuts"])
	}
}

func n7yIxRevByParam(typ string, values []any, mp map[string]any) map[string]any {
	d := map[string]any{"type": typ}
	if values != nil {
		d["values"] = values
	}
	return map[string]any{"reversibility_by": map[string]any{"param": "p", "map": mp}, "params": map[string]any{"p": d}}
}

// A boolean parameter whose map covers both values needs no default outcome; any other type's `values` are not a domain.
func TestN7yIxVerbReversibilityDomains(t *testing.T) {
	both := map[string]any{"true": "reversible", "false": "reversible"}
	if got := ixVerbReversibility(n7yIxRevByParam("boolean", nil, both)); got != "reversible" {
		t.Fatalf("boolean covered: %q", got)
	}
	ab := map[string]any{"a": "reversible", "b": "reversible"}
	if got := ixVerbReversibility(n7yIxRevByParam("string", []any{"a", "b"}, ab)); got != "reversible" {
		t.Fatalf("string covered: %q", got)
	}
	if got := ixVerbReversibility(n7yIxRevByParam("integer", []any{"a", "b"}, ab)); got != "irreversible" {
		t.Fatalf("an integer's values are no domain: %q", got)
	}
}

// A set parameter's value must be a list.
func TestN7yIxCanonValueSetMustBeIterable(t *testing.T) {
	defer func() {
		th, ok := recover().(ixThrow)
		if !ok || th.msg != "not iterable" {
			t.Fatalf("recovered %#v", th)
		}
	}()
	ixCanonValue(map[string]any{"type": "set"}, "abc")
	t.Fatal("no throw")
}
