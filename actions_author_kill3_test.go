package pca

import (
	"strings"
	"testing"
)

func TestK9xAuShorthandOptionErrors(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{"message(1,2)", "'message' takes at most 1 positional argument(s)"},
		{"message(x)", "message length must be an integer, got 'x'"},
		{"count(1,2)", "'count' takes at most 1 positional argument(s)"},
		{"count(x)", "count max must be an integer, got 'x'"},
		{"money(USD, min=x)", "money min must be an integer, got 'x'"},
		{"money(USD, exp=x)", "money exp must be an integer, got 'x'"},
	} {
		p, err := ActionParseParamShorthand(c.src)
		if p != nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v %v", c.src, p, err)
		}
	}
}

// A duplicate YAML key is refused at the position of the second key, not at 1:1.
func TestK9xAuLoadTextReportsYamlErrorPosition(t *testing.T) {
	res := ActionLoadText("a: 1\na: 2\n", "yaml")
	errs, _ := res["errors"].([]any)
	if len(errs) != 1 {
		t.Fatalf("errors: %v", res["errors"])
	}
	e, _ := errs[0].(map[string]any)
	if e["message"] != "not YAML: Map keys must be unique" || e["line"] != 2 || e["column"] != 1 {
		t.Fatalf("got %v", e)
	}
}

// With only one bound the integer is unbounded.
func TestK9xAuPIntWithOneBoundIsUnbounded(t *testing.T) {
	n := 5
	for _, c := range []struct{ lo, hi *int }{{&n, nil}, {nil, &n}} {
		p, err := ActionPInt(c.lo, c.hi, nil)
		if err != nil || p["type"] != "integer" {
			t.Fatalf("got %v %v", p, err)
		}
		if _, has := p["min"]; has {
			t.Fatalf("min set: %v", p)
		}
		if _, has := p["max"]; has {
			t.Fatalf("max set: %v", p)
		}
	}
}
