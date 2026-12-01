package pca

import (
	"math"
	"strings"
	"testing"
)

func TestPolicyBridgeKillIndexTop(t *testing.T) {
	for _, c := range []struct {
		text string
		want int
	}{
		{`"a,b",c`, 5},  // a quoted comma is not top level, and the closing quote ends the string
		{`(a,b),c`, 5},  // nor is one inside parentheses
		{`[a,b],c`, 5},  // brackets
		{`{a,b},c`, 5},  // braces
		{`a,b`, 1},      // plain
		{`"a,b"`, -1},   // only inside a string
		{`((a,b)),c`, 7}, // nested depth returns to zero
	} {
		if got := pbIndexTop(c.text, ","); got != c.want {
			t.Errorf("pbIndexTop(%q) = %d, want %d", c.text, got, c.want)
		}
	}
}

func TestPolicyBridgeKillTruthy(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{
		{nil, false}, {true, true}, {false, false}, {"", false}, {"x", true},
		{jsNumber(0), false}, {jsNumber(1), true}, {jsNumber(2), true}, {jsNumber(-1), true},
		{math.NaN(), false}, {map[string]any{}, true}, {[]any{}, true},
	} {
		if got := pbTruthy(c.v); got != c.want {
			t.Errorf("pbTruthy(%#v) = %v", c.v, got)
		}
	}
}

func TestPolicyBridgeKillLength(t *testing.T) {
	if n, ok, err := pbLength(nil); n != 0 || ok || err == nil || !strings.Contains(err.Error(), "null") {
		t.Errorf("nil: %d %v %v", n, ok, err)
	}
	if n, ok, err := pbLength([]any{1, 2, 3}); n != 3 || !ok || err != nil {
		t.Errorf("list: %d %v %v", n, ok, err)
	}
	if n, ok, err := pbLength("abcd"); n != 4 || !ok || err != nil {
		t.Errorf("string: %d %v %v", n, ok, err)
	}
	if n, ok, err := pbLength(jsNumber(5)); n != 0 || ok || err != nil {
		t.Errorf("number: %d %v %v", n, ok, err)
	}
}

func TestPolicyBridgeKillDecideShapes(t *testing.T) {
	ctx := map[string]any{"action": map[string]any{"verb": "v", "resource": "r"}}
	for name, c := range map[string]struct {
		res  map[string]any
		want string
	}{
		"report not an object": {map[string]any{"report": "x", "denies": []any{}}, "undefined"},
		"report no errors":     {map[string]any{"report": map[string]any{}, "denies": []any{}}, "undefined"},
		"report null errors":   {map[string]any{"report": map[string]any{"errors": nil}, "denies": []any{}}, "null"},
		"no denies":            {map[string]any{"predicates": []any{}}, "undefined"},
		"null denies":          {map[string]any{"denies": nil, "predicates": []any{}}, "null"},
	} {
		if _, err := PolicyBridgeDecide(c.res, ctx); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// an empty error list is a complete translation; a non-empty one fails closed
	ok := map[string]any{"report": map[string]any{"errors": []any{}}, "denies": []any{}, "predicates": []any{}}
	if d, err := PolicyBridgeDecide(ok, ctx); err != nil || d["reason"] == "translation incomplete (fail closed)" {
		t.Errorf("empty errors: %v %v", d, err)
	}
	bad := map[string]any{"report": map[string]any{"errors": []any{"e"}}, "denies": []any{}, "predicates": []any{}}
	if d, err := PolicyBridgeDecide(bad, ctx); err != nil || d["reason"] != "translation incomplete (fail closed)" || d["allowed"] != false {
		t.Errorf("errors: %v %v", d, err)
	}
	if d, err := PolicyBridgeDecide(map[string]any{"denies": []any{}, "predicates": []any{}}, ctx); err != nil || d["allowed"] != false {
		t.Errorf("no report: %v %v", d, err)
	}
}
