package pca

import (
	"strings"
	"testing"
)

func n1zHasParam(fs []map[string]any, rule, param, sub string) bool {
	for _, f := range fs {
		if f["rule"] == rule && f["param"] == param && strings.Contains(f["message"].(string), sub) {
			return true
		}
	}
	return false
}

func TestN1zLintLastSegAndBindingKeys(t *testing.T) {
	for in, want := range map[string]string{".x": "x", "a.b": "b", "ab": "ab", "a.b.c": "c"} {
		if got := lintLastSeg(in); got != want {
			t.Errorf("lintLastSeg(%q) = %q, want %q", in, got, want)
		}
	}
	b := func(k string, v any) map[string]any { return map[string]any{"bindings": map[string]any{k: v}} }
	l7yStrs(t, "graphql", lintBindingKeys(b("graphql", map[string]any{"op": "q", "field": "f"})), "graphql:q.f")
	l7yStrs(t, "grpc", lintBindingKeys(b("grpc", map[string]any{"service": "s", "method": "m"})), "grpc:s/m")
	var nilMap map[string]any
	for _, k := range []string{"mcp", "openapi", "http", "graphql", "grpc", "asyncapi"} {
		if got := lintBindingKeys(b(k, nilMap)); len(got) != 0 {
			t.Errorf("a null %s binding adds no key: %v", k, got)
		}
	}
}

func TestN1zReversibilityNullDefault(t *testing.T) {
	d := l7yDef("a.b", map[string]any{"k": map[string]any{"type": "integer", "min": jsNumber(0), "max": jsNumber(9)}},
		map[string]any{"reversibility": map[string]any{"by": "k", "map": map[string]any{}, "default": nil}})
	if got := ActionReversibilityFor(d, map[string]any{}); got != "irreversible" {
		t.Fatalf("a null default is irreversible: %q", got)
	}
}

func TestN1zLintMoneyCurrencyRules(t *testing.T) {
	amt := func(unit any) map[string]any {
		return map[string]any{"type": "integer", "role": "money.amount", "min": jsNumber(0), "max": jsNumber(9), "unit": unit}
	}
	cur := func(role string, format any) map[string]any {
		p := map[string]any{"type": "string", "role": role}
		if format != nil {
			p["format"] = format
		}
		return p
	}
	from := map[string]any{"kind": "money", "exp": jsNumber(2), "ccy": map[string]any{"from": "cur"}}
	// the loader refuses a unit of another kind, a currency that is neither a code nor a reference, and a reference to
	// an undeclared parameter, so those shapes reach the rule directly
	direct := func(params map[string]any) []map[string]any {
		var out []map[string]any
		_ = lintOne(l7yDef("a.b", params, nil), coreRegistry, nil, nil, map[string]map[string]any{},
			func(rule string, verb any, message string, param ...string) {
				f := map[string]any{"rule": rule, "message": message}
				if len(param) > 0 {
					f["param"] = param[0]
				}
				out = append(out, f)
			})
		return out
	}
	lint := func(params map[string]any) []map[string]any { return l7yLint(t, nil, l7yDef("a.b", params, nil)) }

	fs := direct(map[string]any{"amt": amt(map[string]any{"kind": "time"})})
	if !n1zHasParam(fs, "LD-002", "amt", "needs a unit of kind money") {
		t.Errorf("a unit of another kind: %v", fs)
	}
	fs = direct(map[string]any{"amt": amt(map[string]any{"kind": "money", "exp": jsNumber(2), "ccy": jsNumber(5)})})
	if !n1zHasParam(fs, "LD-002", "amt", "the currency parameter '' needs") {
		t.Errorf("a currency that is neither a string nor a reference: %v", fs)
	}
	fs = lint(map[string]any{"amt": amt(map[string]any{"kind": "money", "exp": jsNumber(2), "ccy": "USD"})})
	if n1zHasParam(fs, "LD-002", "amt", "") {
		t.Errorf("a literal currency is fine: %v", fs)
	}
	fs = direct(map[string]any{"amt": amt(from)})
	if !n1zHasParam(fs, "LD-002", "amt", "the currency parameter 'cur' needs") {
		t.Errorf("a missing currency parameter: %v", fs)
	}
	fs = lint(map[string]any{"amt": amt(from), "cur": cur("money.currency", "iso_currency")})
	if n1zHasParam(fs, "LD-002", "amt", "") || n1zHasParam(fs, "LD-002", "cur", "") {
		t.Errorf("a declared iso currency parameter is fine: %v", fs)
	}
	fs = lint(map[string]any{"amt": amt(from), "cur": cur("money.currency", nil)})
	if !n1zHasParam(fs, "LD-002", "amt", "the currency parameter 'cur' needs") || !n1zHasParam(fs, "LD-002", "cur", "needs the iso_currency format") {
		t.Errorf("a currency parameter without the format: %v", fs)
	}
	fs = lint(map[string]any{"amt": amt(from), "cur": cur("contact.email", "iso_currency")})
	if !n1zHasParam(fs, "LD-002", "amt", "the currency parameter 'cur' needs") {
		t.Errorf("a currency parameter with the wrong role: %v", fs)
	}
}

func TestN1zLintNumericBoundsSkipIDsAndLimits(t *testing.T) {
	fs := l7yLint(t, nil, l7yDef("a.b", map[string]any{
		"a_id":  map[string]any{"type": "integer", "role": "id.thing"},
		"b":     map[string]any{"type": "integer"},
		"c_lim": map[string]any{"type": "integer", "role": "count.limit", "max": jsNumber(5)},
	}, nil))
	if !n1zHasParam(fs, "LD-003", "b", "needs both min and max") || n1zHasParam(fs, "LD-003", "a_id", "") || n1zHasParam(fs, "LD-003", "c_lim", "") {
		t.Errorf("only the plain integer needs bounds, and the id before it must not stop the scan: %v", fs)
	}
}

func TestN1zLintPersonalDataSources(t *testing.T) {
	for name, p := range map[string]map[string]any{
		"tag":     {"type": "string", "tags": []any{"pii"}},
		"contact": {"type": "string", "role": "contact.email"},
		"person":  {"type": "string", "role": "person.name"},
	} {
		fs := l7yLint(t, nil, l7yDef("a.send_mail", map[string]any{"e": p}, nil))
		l7yWant(t, name, fs, "LD-005", "personal data can be sent", true)
	}
}

func TestN1zLintCompensationThatCannotUndo(t *testing.T) {
	s := map[string]any{"type": "string"}
	orig := l7yDef("a.b", map[string]any{"b": s}, map[string]any{"reversibility": "reversible", "compensates": "a.c"})
	comp := l7yDef("a.c", map[string]any{"a": s, "b": s}, nil)
	fs := l7yLint(t, nil, orig, comp)
	l7yWant(t, "cannot undo", fs, "LD-010", "which cannot undo it", true)
}

func TestN1zLintTextColumnDefaultsToOne(t *testing.T) {
	f := func(col any) []any {
		return []any{map[string]any{"severity": "error", "rule": "LD-001", "file": "f.json", "line": jsNumber(3), "column": col, "message": "m"}}
	}
	if got := ActionLintText(f(nil)); !strings.Contains(got, "LD-001  f.json:3:1: m") {
		t.Errorf("a null column is 1: %q", got)
	}
	if got := ActionLintText(f(jsNumber(7))); !strings.Contains(got, "LD-001  f.json:3:7: m") {
		t.Errorf("a given column is kept: %q", got)
	}
}
