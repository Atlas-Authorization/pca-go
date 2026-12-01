package pca

import "testing"

func n5yTwoVerbSchema() map[string]any {
	return map[string]any{"verbs": []any{
		map[string]any{"verb": "pay", "params": map[string]any{"amount": map[string]any{"type": "integer"}}},
		map[string]any{"verb": "refund", "params": map[string]any{}},
	}}
}

func n5yVetoFor(verb any, where ...any) map[string]any {
	return map[string]any{"vetoes": []any{map[string]any{"when": map[string]any{"verb": verb, "where": where}}}}
}

// A falsy `values` entry is dropped from the verb shape rather than copied.
func TestN5yVerbShapeDropsFalsyValues(t *testing.T) {
	for _, v := range []any{nil, "", false, 0.0} {
		src := killValSchema(map[string]any{"amount": map[string]any{"type": "string", "values": v}})
		ps := anlVerbShapes(src)[0].(map[string]any)["params"].(map[string]any)["amount"].(map[string]any)
		if _, has := ps["values"]; has {
			t.Fatalf("values %#v kept: %v", v, ps)
		}
	}
}

// A verb that is not a string is never matched to a declared verb, not even to the empty-named one.
func TestN5yNonStringVerbIsUndeclared(t *testing.T) {
	src := map[string]any{"verbs": []any{map[string]any{"verb": "", "params": map[string]any{}}}}
	res := anlValidatePolicyAgainstSchema(n5yVetoFor(5.0), src, nil)
	fs := killValFindings(res, "undeclared-verb")
	if len(fs) != 1 || fs[0]["severity"] != "warn" {
		t.Fatalf("findings: %v", res["findings"])
	}
}

// A parameter declared by only some of the verbs names the verbs that lack it.
func TestN5yPartlyDeclaredParamNamesLackingVerbs(t *testing.T) {
	pol := n5yVetoFor([]any{"pay", "refund"}, killValLeaf("action.params.amount", "eq", 5.0))
	res := anlValidatePolicyAgainstSchema(pol, n5yTwoVerbSchema(), nil)
	fs := killValFindings(res, "undeclared-param")
	if len(fs) != 1 || fs[0]["severity"] != "warn" || fs[0]["message"] != "parameter 'amount' is not declared by refund" {
		t.Fatalf("findings: %v", res["findings"])
	}
}

// An undeclared parameter does not stop the later leaves of the same where entry from being checked.
func TestN5yUndeclaredParamKeepsCheckingLaterLeaves(t *testing.T) {
	grp := map[string]any{"all_of": []any{
		killValLeaf("action.params.q", "eq", "x"),
		killValLeaf("action.params.r", "eq", "x"),
	}}
	res := anlValidatePolicyAgainstSchema(killValVeto(grp), killValSchema(killValParam("integer")), nil)
	fs := killValFindings(res, "undeclared-param")
	if len(fs) != 2 || fs[1]["message"] != "parameter 'r' is declared by none of pay" {
		t.Fatalf("findings: %v", res["findings"])
	}
}

// Only "in" and "nin" read a list value as its elements.
func TestN5yListValueSplitForInAndNin(t *testing.T) {
	for _, op := range []string{"in", "nin"} {
		res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", op, []any{1.0, 2.0})), killValSchema(killValParam("integer")), nil)
		if len(killValFindings(res, "type-mismatch")) != 0 {
			t.Fatalf("%s: %v", op, res["findings"])
		}
	}
	res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", "eq", []any{1.0})), killValSchema(killValParam("integer")), nil)
	if len(killValFindings(res, "type-mismatch")) != 1 {
		t.Fatalf("eq: %v", res["findings"])
	}
}

// The range of an ordering operator is closed on the bound that can still be satisfied.
func TestN5yIntegerRangeBoundaries(t *testing.T) {
	type tc struct {
		op   string
		val  float64
		p    map[string]any
		dead bool
	}
	min5 := map[string]any{"amount": map[string]any{"type": "integer", "min": 5.0}}
	max10 := map[string]any{"amount": map[string]any{"type": "integer", "max": 10.0}}
	cases := []tc{
		{"lte", 4, min5, true}, {"lte", 5, min5, false},
		{"gte", 11, max10, true}, {"gte", 10, max10, false},
	}
	for _, c := range cases {
		res := anlValidatePolicyAgainstSchema(killValVeto(killValLeaf("action.params.amount", c.op, c.val)), killValSchema(c.p), nil)
		if got := len(killValFindings(res, "out-of-range")); (got == 1) != c.dead || got > 1 {
			t.Fatalf("%s %v: %v", c.op, c.val, res["findings"])
		}
	}
}
