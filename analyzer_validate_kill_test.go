package pca

import "testing"

func killValSchema(params map[string]any) map[string]any {
	return map[string]any{"verbs": []any{map[string]any{"verb": "pay", "params": params}}}
}

func killValLeaf(field, op string, val any) map[string]any {
	return map[string]any{"field": field, "op": op, "value": val}
}

func killValVeto(where ...any) map[string]any {
	return map[string]any{"vetoes": []any{map[string]any{"when": map[string]any{"verb": "pay", "where": where}}}}
}

func killValPred(where ...any) map[string]any {
	return map[string]any{"predicates": []any{map[string]any{"verb": "pay", "resource": "*", "where": where}}}
}

func killValFindings(res map[string]any, code string) []map[string]any {
	var out []map[string]any
	for _, f := range res["findings"].([]any) {
		m := f.(map[string]any)
		if m["code"] == code {
			out = append(out, m)
		}
	}
	return out
}

func killValParam(typ string) map[string]any {
	return map[string]any{"amount": map[string]any{"type": typ}}
}

func TestKillValGroupsAreWalkedForParams(t *testing.T) {
	leaf := killValLeaf("action.params.q", "eq", "x")
	for name, grp := range map[string]map[string]any{
		"any_of": {"any_of": []any{leaf}},
		"not":    {"not": leaf},
		"all_of": {"all_of": []any{leaf}},
	} {
		res := anlValidatePolicyAgainstSchema(killValVeto(grp), killValSchema(killValParam("integer")), nil)
		fs := killValFindings(res, "undeclared-param")
		if len(fs) != 1 || fs[0]["severity"] != "error" || fs[0]["where"] != "vetoes[0].where[0]" ||
			fs[0]["message"] != "parameter 'q' is declared by none of pay" {
			t.Fatalf("%s: %v", name, res["findings"])
		}
	}
}

func TestKillValSkipsNonParamLeaves(t *testing.T) {
	res := anlValidatePolicyAgainstSchema(killValVeto(
		map[string]any{"op": "eq"},
		killValLeaf("subject.role_name_long", "eq", "x"),
	), killValSchema(killValParam("integer")), nil)
	if len(res["findings"].([]any)) != 0 || res["ok"] != true {
		t.Fatalf("findings: %v", res["findings"])
	}
}

func TestKillValTypeMismatchOperators(t *testing.T) {
	for _, op := range []string{"eq", "ne", "in", "nin", "lt", "lte", "gt", "gte"} {
		var val any = "a"
		if op == "in" || op == "nin" {
			val = []any{"a"}
		}
		res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", op, val)), killValSchema(killValParam("integer")), nil)
		fs := killValFindings(res, "type-mismatch")
		want := "'amount' is integer but is compared (" + op + ") with string"
		if len(fs) != 1 || fs[0]["severity"] != "error" || fs[0]["where"] != "vetoes[0].where[0]" || fs[0]["message"] != want {
			t.Fatalf("%s: %v", op, res["findings"])
		}
	}
	// an operator outside the comparison set is not type checked
	res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", "matches", "a")), killValSchema(killValParam("integer")), nil)
	if len(res["findings"].([]any)) != 0 {
		t.Fatalf("matches: %v", res["findings"])
	}
	// a ref compares against another field, so the literal is not type checked
	ref := killValLeaf("action.params.amount", "eq", "a")
	ref["ref"] = "action.params.other"
	res = anlValidatePolicyAgainstSchema(killValVeto(ref), killValSchema(killValParam("integer")), nil)
	if len(killValFindings(res, "type-mismatch")) != 0 {
		t.Fatalf("ref: %v", res["findings"])
	}
}

func TestKillValListValueOnlySplitForInOps(t *testing.T) {
	// a scalar under "in" is one value
	res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", "in", "a")), killValSchema(killValParam("integer")), nil)
	fs := killValFindings(res, "type-mismatch")
	if len(fs) != 1 || fs[0]["message"] != "'amount' is integer but is compared (in) with string" {
		t.Fatalf("scalar in: %v", res["findings"])
	}
	// a list under "eq" is one object value, not its elements
	res = anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", "eq", []any{"a"})), killValSchema(killValParam("string")), nil)
	fs = killValFindings(res, "type-mismatch")
	if len(fs) != 1 || fs[0]["message"] != "'amount' is string but is compared (eq) with object" {
		t.Fatalf("list eq: %v", res["findings"])
	}
}

func TestKillValOrderingOperatorByType(t *testing.T) {
	for _, typ := range []string{"string", "date"} {
		res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", "lt", "b")), killValSchema(killValParam(typ)), nil)
		fs := killValFindings(res, "ordering-on-string")
		if len(fs) != 1 || fs[0]["severity"] != "warn" || fs[0]["message"] != "'amount' is "+typ+": ordering follows UTF-8 byte order" || len(killValFindings(res, "type-mismatch")) != 0 {
			t.Fatalf("%s: %v", typ, res["findings"])
		}
	}
	res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", "lt", true)), killValSchema(killValParam("boolean")), nil)
	fs := killValFindings(res, "type-mismatch")
	if len(fs) != 1 || fs[0]["severity"] != "error" || fs[0]["message"] != "ordering operator lt on boolean parameter 'amount'" || len(killValFindings(res, "ordering-on-string")) != 0 {
		t.Fatalf("boolean: %v", res["findings"])
	}
}

func TestKillValEmptyInListHasNoFirstValue(t *testing.T) {
	p := map[string]any{"amount": map[string]any{"type": "string", "values": []any{"a"}}}
	res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", "in", []any{})), killValSchema(p), nil)
	if len(res["findings"].([]any)) != 0 || res["ok"] != true {
		t.Fatalf("findings: %v", res["findings"])
	}
}

func TestKillValIntegerRangeFindings(t *testing.T) {
	type tc struct {
		name, op string
		val      any
		p        map[string]any
		code     string
		sev      string
		msg      string
	}
	bounds := func(kv ...any) map[string]any {
		d := map[string]any{"type": "integer"}
		for i := 0; i < len(kv); i += 2 {
			d[kv[i].(string)] = kv[i+1]
		}
		return map[string]any{"amount": d}
	}
	dead := func(op, v, rng string) string {
		return "'amount' " + op + " " + v + " can never hold: the schema bounds it to " + rng
	}
	cases := []tc{
		{"above max", "eq", 100.0, bounds("min", 1.0, "max", 10.0), "out-of-range", "error", dead("eq", "100", "[1, 10]")},
		{"at max", "eq", 10.0, bounds("min", 1.0, "max", 10.0), "", "", ""},
		{"at min", "eq", 1.0, bounds("min", 1.0, "max", 10.0), "", "", ""},
		{"below min", "eq", 0.0, bounds("min", 1.0, "max", 10.0), "out-of-range", "error", dead("eq", "0", "[1, 10]")},
		{"max only dead", "eq", 100.0, bounds("max", 10.0), "out-of-range", "error", dead("eq", "100", "[-inf, 10]")},
		{"max only inside", "eq", 5.0, bounds("max", 10.0), "", "", ""},
		{"min only dead", "eq", 0.0, bounds("min", 1.0), "out-of-range", "error", dead("eq", "0", "[1, inf]")},
		{"min only inside", "eq", 5.0, bounds("min", 1.0), "", "", ""},
		{"null max", "eq", 100.0, bounds("min", 1.0, "max", nil), "out-of-range", "error", dead("eq", "100", "[1, inf]")},
		{"null min", "eq", -5.0, bounds("min", nil, "max", 10.0), "out-of-range", "error", dead("eq", "-5", "[-inf, 10]")},
		{"lt with only max", "lt", 20.0, bounds("max", 10.0), "", "", ""},
		{"gte below only min", "gte", 3.0, bounds("min", 5.0), "redundant-bound", "info", "'amount' gte 3 never binds: the schema already bounds it to [5, inf]"},
	}
	for _, c := range cases {
		res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", c.op, c.val)), killValSchema(c.p), nil)
		fs := res["findings"].([]any)
		if c.code == "" {
			if len(fs) != 0 {
				t.Fatalf("%s: %v", c.name, fs)
			}
			continue
		}
		if len(fs) != 1 {
			t.Fatalf("%s: %v", c.name, fs)
		}
		f := fs[0].(map[string]any)
		if f["code"] != c.code || f["severity"] != c.sev || f["message"] != c.msg {
			t.Fatalf("%s: %v", c.name, f)
		}
	}
}

func TestKillValRangeNeedsIntegerNumberAndNoRef(t *testing.T) {
	// a literal compared to another field is not range checked
	ref := killValLeaf("action.params.amount", "eq", 100.0)
	ref["ref"] = "action.params.other"
	p := map[string]any{"amount": map[string]any{"type": "integer", "max": 10.0}}
	res := anlValidatePolicyAgainstSchema(killValVeto(ref), killValSchema(p), nil)
	if len(killValFindings(res, "out-of-range")) != 0 {
		t.Fatalf("ref: %v", res["findings"])
	}
	// a non-integer parameter is not range checked
	pb := map[string]any{"amount": map[string]any{"type": "boolean", "max": 10.0}}
	res = anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", "eq", 100.0)), killValSchema(pb), nil)
	if len(killValFindings(res, "out-of-range")) != 0 {
		t.Fatalf("boolean: %v", res["findings"])
	}
	// a numeric string is not a number
	res = anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", "eq", "100")), killValSchema(p), nil)
	if len(killValFindings(res, "out-of-range")) != 0 {
		t.Fatalf("string: %v", res["findings"])
	}
}

func killValUnitSchema(unit any) map[string]any {
	return killValSchema(map[string]any{"amount": map[string]any{"type": "integer", "unit": unit}})
}

func TestKillValUnitTagFallsBackToTheParameterPath(t *testing.T) {
	tag := map[string]any{"kind": "money", "currency": "USD", "exponent": 2.0}
	opts := map[string]any{
		"units":       map[string]any{"action.params.amount": tag},
		"schemaUnits": map[string]any{"usd": tag},
	}
	pol := killValPred(killValLeaf("action.params.amount.x", "lt", 5.0))
	res := anlValidatePolicyAgainstSchema(pol, killValUnitSchema("usd"), opts)
	if len(killValFindings(res, "unit-missing")) != 0 || len(killValFindings(res, "unit-mismatch")) != 0 {
		t.Fatalf("findings: %v", res["findings"])
	}
}

func TestKillValNonStringUnitHasNoSchemaUnit(t *testing.T) {
	opts := map[string]any{
		"units":       map[string]any{"action.params.amount": map[string]any{"kind": "money", "currency": "USD", "exponent": 2.0}},
		"schemaUnits": map[string]any{"": map[string]any{"kind": "money", "currency": "EUR", "exponent": 2.0}},
	}
	pol := killValPred(killValLeaf("action.params.amount", "lt", 5.0))
	res := anlValidatePolicyAgainstSchema(pol, killValUnitSchema(1.0), opts)
	if len(killValFindings(res, "unit-mismatch")) != 0 || len(killValFindings(res, "unit-missing")) != 0 {
		t.Fatalf("findings: %v", res["findings"])
	}
}
