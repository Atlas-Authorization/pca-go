package pca

import (
	"math"
	"testing"
)

func TestL4SchemaNumberRefusesInfinities(t *testing.T) {
	for _, f := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		r, err := SchemaValidate(map[string]any{"type": "number"}, f)
		if err != nil || r["valid"] != false {
			t.Fatalf("%v is no JSON number: %v %v", f, r, err)
		}
	}
	if r, _ := SchemaValidate(map[string]any{"type": "number"}, 1.5); r["valid"] != true {
		t.Fatal("1.5 is a number")
	}
}

func TestL4SchemaIntegerRefusesNegativeZero(t *testing.T) {
	s := map[string]any{"type": "integer"}
	if r, _ := SchemaValidate(s, math.Copysign(0, -1)); r["valid"] != false {
		t.Fatal("-0 is not an integer")
	}
	if r, _ := SchemaValidate(s, 0.0); r["valid"] != true {
		t.Fatal("0 is an integer")
	}
}

func TestL4SchemaStringifyNonFinite(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{{math.NaN(), "null"}, {math.Inf(1), "null"}, {math.Inf(-1), "null"}, {struct{}{}, "null"}, {1.5, "1.5"}, {0.0, "0"}} {
		if got := schemaStringify(c.v); got != c.want {
			t.Fatalf("%v: got %q want %q", c.v, got, c.want)
		}
	}
}

func TestL4SchemaTruthy(t *testing.T) {
	for v, want := range map[string]bool{"nil": false, "false": false, "empty": false, "zero": false, "true": true, "str": true, "one": true} {
		got := schemaTruthy(map[string]any{"nil": nil, "false": false, "empty": "", "zero": 0.0, "true": true, "str": "a", "one": 1.0}[v])
		if got != want {
			t.Fatalf("%s: got %v", v, got)
		}
	}
}

func TestL4SchemaRequiredEntryMustBeString(t *testing.T) {
	r, err := SchemaValidate(map[string]any{"required": []any{1.0}}, map[string]any{})
	if err == nil || r != nil {
		t.Fatalf("a non-string required entry is an error: %v %v", r, err)
	}
}
