package pca

// Behaviour tests for the intent ontology: invisible-character class, code-point iteration, throw conditions, the checker's
// per-code defects, template instantiation (verb lookup, dropped grants and bounds), slot typing and amount parsing.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func goalKillParse(t *testing.T, s string) any {
	t.Helper()
	v, err := ParseJSONLenient([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func goalKillErr(f func()) error {
	_, err := anlTry(func() any { f(); return nil })
	return err
}

func goalKillAt(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("path %v: not an object at %q (%#v)", path, k, v)
			}
			v = m[k]
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				t.Fatalf("path %v: no element %d (%#v)", path, k, v)
			}
			v = l[k]
		}
	}
	return v
}

func goalKillHas(issues []any, code, where, msg string) bool {
	for _, x := range issues {
		m := x.(map[string]any)
		if m["code"] != code {
			continue
		}
		if where != "" && fmt.Sprint(m["where"]) != where {
			continue
		}
		if msg != "" && !strings.Contains(fmt.Sprint(m["msg"]), msg) {
			continue
		}
		return true
	}
	return false
}

const goalKillVerbsPay = `[{"id":"pay","effect":"irreversible","resource_type":"t","params":{"amount":{"kind":"money","ccys":["USD"]},"memo":{"kind":"text"},"tag":{"kind":"enum","values":["a","b"]},"who":{"kind":"id","of":"t"}}},{"id":"look","effect":"read","resource_type":"t","params":{}}]`

const goalKillVerbsUV = `[{"id":"u","effect":"reversible","resource_type":"t","params":{"amount":{"kind":"count"}}},{"id":"v","effect":"irreversible","resource_type":"t","params":{"amount":{"kind":"money","ccys":["USD","EUR"]}}}]`

func goalKillOnt(verbs, tpl string) string {
	return `{"id":"o","version":1,"domain":"d","types":[{"id":"t","id_prefix":"t_"}],"units":{"USD":{"kind":"money","exponent":2},"EUR":{"kind":"money","exponent":2},"count":{"kind":"count"}},"relations":[],"verbs":` + verbs + `,"aliases":{},"templates":[` + tpl + `]}`
}

func goalKillTpl(slots, grants, prohibits, bounds, example string) string {
	return `{"id":"tpl","title":"x","phrases":[],"slots":[` + slots + `],"grants":[` + grants + `],"prohibits":[` + prohibits + `],"bounds":[` + bounds + `],"example":` + example + `}`
}

func goalKillCheck(t *testing.T, tpl string) []any {
	t.Helper()
	o := goalKillParse(t, goalKillOnt(goalKillVerbsPay, tpl))
	issues, err := GoalCheckOntology(o)
	if err != nil {
		t.Fatalf("check refused: %v", err)
	}
	return issues
}

func goalKillInst(t *testing.T, tpl string) (map[string]any, error) {
	t.Helper()
	o := goalKillParse(t, goalKillOnt(goalKillVerbsUV, tpl))
	return GoalInstantiateTemplate(o, "tpl", goalKillParse(t, `{}`), goalKillParse(t, `{"principal":"p","nl":""}`))
}

const goalKillGrantExact = `{"gid":"g","verb":"look","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}}`

func TestGoalKillInvisibleRunes(t *testing.T) {
	for _, r := range []rune{0x200b, 0x200c, 0x200f, 0x2060, 0xfeff} {
		if !goalOntologyInvisRune(r) {
			t.Fatalf("U+%04X must be invisible", r)
		}
	}
	for _, r := range []rune{'a', 0x200a, 0x2010, 0x205f, 0x2061, 0xfefe} {
		if goalOntologyInvisRune(r) {
			t.Fatalf("U+%04X must not be invisible", r)
		}
	}
	if !goalOntologyHasInvis("​ab") {
		t.Fatal("an invisible first character must be found")
	}
	if goalOntologyHasInvis("ab") {
		t.Fatal("plain text has no invisible character")
	}
}

func TestGoalKillIterCodePoints(t *testing.T) {
	cases := []struct {
		in   string
		want []any
	}{
		{"a\U0001F600b", []any{"a", "\U0001F600", "b"}},
		{"\U00010000", []any{"\U00010000"}},
		{"\xed\xa0\x80", []any{"\xed\xa0\x80"}},
		{"a\xed\xa0\x80", []any{"a", "\xed\xa0\x80"}},
		{"\xed\xa0\x80b", []any{"\xed\xa0\x80", "b"}},
	}
	for _, c := range cases {
		var got []any
		if err := goalKillErr(func() { got = goalOntologyIter(c.in) }); err != nil {
			t.Fatalf("iter %q: %v", c.in, err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Fatalf("iter %q = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestGoalKillThrowConditions(t *testing.T) {
	if err := goalKillErr(func() { goalOntologyStartsWith(5, "a") }); err == nil || !strings.Contains(err.Error(), "startsWith") {
		t.Fatalf("a non-string receiver must throw, got %v", err)
	}
	if err := goalKillErr(func() { goalOntologyDigest("\xed\xa0\x80") }); err == nil {
		t.Fatal("an ontology that cannot be canonicalized must throw")
	}
	o := goalKillParse(t, `{"verbs":[{"id":"pay"}],"aliases":{}}`)
	if err := goalKillErr(func() { goalResolveVerb(o, 5) }); err == nil || !strings.Contains(err.Error(), "word.trim") {
		t.Fatalf("a non-string word must throw, got %v", err)
	}
}

func TestGoalKillParamTyEmptyCcys(t *testing.T) {
	p := goalKillParse(t, `{"kind":"money","ccys":[]}`)
	ty := goalOntologyParamTy(p, nil)
	u := ty["u"].(map[string]any)
	if !anlIsUndef(u["ccy"]) {
		t.Fatalf("a money parameter without currencies has an undefined currency, got %#v", u["ccy"])
	}
}

func TestGoalKillOntologyForGoalCurrency(t *testing.T) {
	o := goalKillParse(t, `{"verbs":[{"id":"pay","effect":"irreversible","params":{"amount":{"kind":"money","ccys":["USD","EUR"]}}}]}`)
	g := goalKillParse(t, `{"grants":[],"prohibits":[],"escalateOn":[],"bounds":[{"cap":{"u":{"k":"money","ccy":"EUR"}}}]}`)
	got, err := GoalOntologyForGoal(o, g, nil)
	if err != nil {
		t.Fatal(err)
	}
	ccy := goalKillAt(t, got["verbs"], 0, "params", 0, "ty", "u", "ccy")
	if ccy != "EUR" {
		t.Fatalf("money parameters take the goal's currency, got %v", ccy)
	}
}

func TestGoalKillCheckUnbounded(t *testing.T) {
	gany := func(verb string) string {
		return `{"gid":"g","verb":"` + verb + `","res":{"k":"any"},"cond":{"k":"cmp","op":"eq","l":{"k":"param","path":"tag"},"r":{"k":"slot","slot":"zz"}}}`
	}
	gexact := `{"gid":"g","verb":"pay","res":{"k":"exact","id":"t_1"},"cond":{"k":"cmp","op":"eq","l":{"k":"param","path":"tag"},"r":{"k":"slot","slot":"zz"}}}`
	bound := `{"bid":"b","agg":"count","over":"all","cap":{"u":{"k":"count"},"n":3},"onExceed":"deny"}`
	const where = "template:tpl.g"
	const msg = "wildcard resource in a template"
	cases := []struct {
		name   string
		grant  string
		bounds string
		want   bool
	}{
		{"wildcard non-read, no bound", gany("pay"), "", true},
		{"wildcard read, no bound", gany("look"), "", true},
		{"wildcard non-read, bounded", gany("pay"), bound, true},
		{"wildcard read, bounded", gany("look"), bound, false},
		{"exact resource", gexact, "", false},
	}
	for _, c := range cases {
		issues := goalKillCheck(t, goalKillTpl("", c.grant, "", c.bounds, `{}`))
		if got := goalKillHas(issues, "unbounded", where, msg); got != c.want {
			t.Fatalf("%s: unbounded issue = %v, want %v (%v)", c.name, got, c.want, issues)
		}
	}
}

func TestGoalKillCheckBoundCap(t *testing.T) {
	bound := `{"bid":"b","agg":"count","over":"all","cap":{"u":{"k":"count"},"n":1},"cap_slot":"cs","onExceed":"deny"}`
	bad := goalKillCheck(t, goalKillTpl(`{"name":"cs","kind":"enum","values":["a"],"mandatory":true}`, goalKillGrantExact, "", bound, `{"cs":"a"}`))
	if !goalKillHas(bad, "bound_cap", "template:tpl.b", "cap slot must be money or count") {
		t.Fatalf("an enum cap slot is refused: %v", bad)
	}
	if !goalKillHas(bad, "bound_cap", "template:tpl.b", "count bound needs a count slot") {
		t.Fatalf("a count bound needs a count slot: %v", bad)
	}
	good := goalKillCheck(t, goalKillTpl(`{"name":"cs","kind":"count","mandatory":true}`, goalKillGrantExact, "", bound, `{"cs":{"n":2}}`))
	if goalKillHas(good, "bound_cap", "", "") {
		t.Fatalf("a count cap slot is accepted: %v", good)
	}
}

func TestGoalKillCheckSumBoundValue(t *testing.T) {
	slot := `{"name":"m","kind":"money","ccy":"USD","mandatory":true}`
	noParam := `{"bid":"b","agg":"sum","over":"all","cap":{"u":{"k":"money","ccy":"USD"},"n":0},"cap_slot":"m","onExceed":"deny"}`
	withParam := `{"bid":"b","agg":"sum","over":"all","param":"amount","cap":{"u":{"k":"money","ccy":"USD"},"n":0},"cap_slot":"m","onExceed":"deny"}`
	issues := goalKillCheck(t, goalKillTpl(slot, goalKillGrantExact, "", noParam, `{}`))
	if !goalKillHas(issues, "bound_value", "template:tpl.b", "sum bound has no value parameter") {
		t.Fatalf("a sum bound needs a value parameter: %v", issues)
	}
	issues = goalKillCheck(t, goalKillTpl(slot, goalKillGrantExact, "", withParam, `{}`))
	if goalKillHas(issues, "bound_value", "", "") {
		t.Fatalf("a sum bound with a parameter is fine: %v", issues)
	}
}

func TestGoalKillCheckHoleIdMustBeString(t *testing.T) {
	tpl := goalKillTpl(`{"name":true,"kind":"count","mandatory":true}`, goalKillGrantExact, "", "", `{}`)
	o := goalKillParse(t, goalKillOnt(goalKillVerbsPay, tpl))
	_, err := GoalCheckOntology(o)
	if err == nil || !strings.Contains(err.Error(), "sequence item") {
		t.Fatalf("a non-string hole id must throw, got %v", err)
	}
}

func TestGoalKillCheckCondLeftSide(t *testing.T) {
	grant := `{"gid":"g","verb":"pay","res":{"k":"exact","id":"t_1"},"cond":{"k":"cmp","op":"lte","l":{"k":"lit","v":{"k":"s","s":"a"}},"r":{"k":"slot","slot":"x"}}}`
	issues := goalKillCheck(t, goalKillTpl("", grant, "", "", `{}`))
	if !goalKillHas(issues, "cond_param", "template:tpl.g", "left side of a comparison must be a declared parameter of the verb") {
		t.Fatalf("a non-parameter left side is refused: %v", issues)
	}
}

func TestGoalKillCheckUndeclaredSlotInCondition(t *testing.T) {
	grant := `{"gid":"g","verb":"pay","res":{"k":"exact","id":"t_1"},"cond":{"k":"cmp","op":"eq","l":{"k":"param","path":"tag"},"r":{"k":"slot","slot":"nope"}}}`
	issues := goalKillCheck(t, goalKillTpl("", grant, "", "", `{}`))
	if !goalKillHas(issues, "slot_undeclared", "template:tpl", "slot nope is used but not declared") {
		t.Fatalf("an undeclared slot is reported: %v", issues)
	}
}

func TestGoalKillCheckSlotKindAgainstParameter(t *testing.T) {
	slotOf := func(kind string) string {
		switch kind {
		case "enum", "enum_list":
			return `{"name":"s","kind":"` + kind + `","values":["a"],"mandatory":true}`
		case "id", "id_list":
			return `{"name":"s","kind":"` + kind + `","of":"t","mandatory":true}`
		}
		return `{"name":"s","kind":"` + kind + `","mandatory":true}`
	}
	cases := []struct {
		path, op, kind string
		mismatch       bool
	}{
		{"tag", "eq", "enum", false},
		{"tag", "in", "enum_list", false},
		{"who", "eq", "id", false},
		{"who", "in", "id_list", false},
		{"memo", "eq", "text", false},
		{"memo", "in", "text_list", false},
		{"memo", "eq", "id", true},
		{"tag", "in", "text_list", true},
		{"who", "eq", "enum", true},
	}
	for _, c := range cases {
		grant := `{"gid":"g","verb":"pay","res":{"k":"exact","id":"t_1"},"cond":{"k":"cmp","op":"` + c.op + `","l":{"k":"param","path":"` + c.path + `"},"r":{"k":"slot","slot":"s"}}}`
		issues := goalKillCheck(t, goalKillTpl(slotOf(c.kind), grant, "", "", `{}`))
		if got := goalKillHas(issues, "cond_type", "template:tpl.g", "does not type-check"); got != c.mismatch {
			t.Fatalf("%s %s %s: type-check issue = %v, want %v (%v)", c.path, c.op, c.kind, got, c.mismatch, issues)
		}
	}
}

func TestGoalKillCheckScalarLiteralWithIn(t *testing.T) {
	cond := `{"k":"and","a":{"k":"cmp","op":"in","l":{"k":"param","path":"tag"},"r":{"k":"lit","v":{"k":"s","s":"a"}}},"b":{"k":"cmp","op":"eq","l":{"k":"param","path":"memo"},"r":{"k":"slot","slot":"zz"}}}`
	grant := `{"gid":"g","verb":"pay","res":{"k":"exact","id":"t_1"},"cond":` + cond + `}`
	issues := goalKillCheck(t, goalKillTpl("", grant, "", "", `{}`))
	if !goalKillHas(issues, "cond_type", "template:tpl.g", "in/nin needs a list") {
		t.Fatalf("in over a scalar literal is refused: %v", issues)
	}
}

func TestGoalKillCheckEmptyAllowSet(t *testing.T) {
	grant := `{"gid":"g","verb":"pay","res":{"k":"exact","id":"t_1"},"cond":{"k":"not","c":{"k":"true"}}}`
	issues := goalKillCheck(t, goalKillTpl("", grant, "", "", `{}`))
	if !goalKillHas(issues, "empty_allow", "template:tpl", "instantiated template has an empty Allow set") {
		t.Fatalf("a grant that admits no case is reported: %v", issues)
	}
}

func TestGoalKillSlotLitsQuantities(t *testing.T) {
	o := goalKillParse(t, `{"types":[{"id":"t","id_prefix":"t_"}]}`)
	lits := func(s, v string) any {
		var got any
		if err := goalKillErr(func() { got = goalSlotLits(o, goalKillParse(t, s), goalKillParse(t, v)) }); err != nil {
			t.Fatalf("slotLits %s %s: %v", s, v, err)
		}
		return got
	}
	quant := func(got any) (string, string) {
		l, ok := got.([]any)
		if !ok || len(l) != 1 {
			t.Fatalf("lits = %#v", got)
		}
		q := l[0].(map[string]any)["q"].(map[string]any)
		return fmt.Sprint(q["u"].(map[string]any)["k"]), fmt.Sprint(q["n"])
	}
	if k, n := quant(lits(`{"kind":"duration"}`, `{"ms":5}`)); k != "duration" || n != "5" {
		t.Fatalf("duration = %s %s", k, n)
	}
	if k, n := quant(lits(`{"kind":"instant"}`, `{"epoch_ms":-5}`)); k != "instant" || n != "-5" {
		t.Fatalf("instant = %s %s", k, n)
	}
	if k, n := quant(lits(`{"kind":"instant","max":5}`, `{"epoch_ms":100}`)); k != "instant" || n != "100" {
		t.Fatalf("an instant is not held to the maximum, got %s %s", k, n)
	}
	if got := lits(`{"kind":"count","max":3}`, `{"n":4}`); got != "above the template maximum" {
		t.Fatalf("count above max = %#v", got)
	}
	for _, c := range [][2]string{
		{`{"kind":"count"}`, `{"ms":5}`},
		{`{"kind":"duration"}`, `{"epoch_ms":5}`},
		{`{"kind":"instant"}`, `{"ms":5}`},
		{`{"kind":"duration"}`, `{"ms":-1}`},
	} {
		if got := lits(c[0], c[1]); got != "ill-typed" {
			t.Fatalf("%s %s = %#v, want ill-typed", c[0], c[1], got)
		}
	}
	if got := lits(`{"kind":"id_list","of":"t"}`, `["bad",5]`); got != "ill-typed" {
		t.Fatalf("an id list stops at its first bad member, got %#v", got)
	}
	if got := lits(`{"kind":"text"}`, `"hello"`); got != nil {
		t.Fatalf("a kind the reference does not handle yields nil, got %#v", got)
	}
}

func TestGoalKillIsListSlot(t *testing.T) {
	tpl := goalKillParse(t, `{"slots":[{"name":"a","kind":"id_list"},{"name":"b"},{"name":"c","kind":"id"}]}`)
	want := map[string]bool{"a": true, "b": false, "c": false, "zz": false}
	for name, w := range want {
		var got bool
		if err := goalKillErr(func() { got = goalOntologyIsListSlot(tpl, name) }); err != nil {
			t.Fatalf("slot %s: %v", name, err)
		}
		if got != w {
			t.Fatalf("slot %s list = %v, want %v", name, got, w)
		}
	}
}

func TestGoalKillInstantiateUnknownTemplate(t *testing.T) {
	o := goalKillParse(t, goalKillOnt(goalKillVerbsUV, goalKillTpl("", "", "", "", `{}`)))
	_, err := GoalInstantiateTemplate(o, "nope", goalKillParse(t, `{}`), goalKillParse(t, `{"principal":"p","nl":""}`))
	if err == nil || !strings.Contains(err.Error(), "unknown template nope") {
		t.Fatalf("an unknown template id is refused by name, got %v", err)
	}
}

func TestGoalKillInstantiateParameterTypeFromGrantVerb(t *testing.T) {
	grant := `{"gid":"g","verb":"v","res":{"k":"exact","id":"t_1"},"cond":{"k":"cmp","op":"lte","l":{"k":"param","path":"amount"},"r":{"k":"lit","v":{"k":"q","q":{"u":{"k":"money","ccy":"EUR"},"n":100}}}}}`
	g, err := goalKillInst(t, goalKillTpl("", grant, "", "", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	ty := goalKillAt(t, g["grants"], 0, "cond", "l", "ty", "u")
	if k := goalKillAt(t, ty, "k"); k != "money" {
		t.Fatalf("the parameter is typed by the grant's own verb, got %v", k)
	}
	if c := goalKillAt(t, ty, "ccy"); c != "EUR" {
		t.Fatalf("the literal's currency is the hint, got %v", c)
	}
}

func TestGoalKillInstantiateFallbackParameterLookup(t *testing.T) {
	prohibit := func(path string) string {
		return `{"pid":"p","target":{"k":"effect","cls":"nonesuch"},"res":{"k":"any","reason":"x"},"cond":{"k":"cmp","op":"lte","l":{"k":"param","path":"` + path + `"},"r":{"k":"lit","v":{"k":"q","q":{"u":{"k":"count"},"n":1}}}}}`
	}
	g, err := goalKillInst(t, goalKillTpl("", "", prohibit("amount"), "", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if k := goalKillAt(t, g["prohibits"], 0, "cond", "l", "ty", "u", "k"); k != "count" {
		t.Fatalf("without a verb the first verb declaring the path types it, got %v", k)
	}
	_, err = goalKillInst(t, goalKillTpl("", "", prohibit("nosuch"), "", `{}`))
	if err == nil || !strings.Contains(err.Error(), "parameter nosuch is not declared by any verb") {
		t.Fatalf("an undeclared parameter is refused by name, got %v", err)
	}
}

func TestGoalKillInstantiateDuplicateGrantIdDropped(t *testing.T) {
	slot := `{"name":"c","kind":"id","of":"t","mandatory":true}`
	grants := `{"gid":"g","verb":"v","res":{"k":"exact","id":"$c"},"cond":{"k":"true"}},{"gid":"g","verb":"v","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}}`
	g, err := goalKillInst(t, goalKillTpl(slot, grants, "", "", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if l := g["grants"].([]any); len(l) != 0 {
		t.Fatalf("a grant id dropped for a hole drops every grant with that id, got %d", len(l))
	}
}

func TestGoalKillInstantiateBoundWithoutGrantsDoesNotStopLater(t *testing.T) {
	slot := `{"name":"c","kind":"id","of":"t","mandatory":true}`
	grants := `{"gid":"g1","verb":"v","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}},{"gid":"g2","verb":"v","res":{"k":"exact","id":"$c"},"cond":{"k":"true"}}`
	bounds := `{"bid":"b1","agg":"count","over":["g2"],"cap":{"u":{"k":"count"},"n":1},"onExceed":"deny"},{"bid":"b2","agg":"count","over":["g1"],"cap":{"u":{"k":"count"},"n":1},"onExceed":"deny"}`
	g, err := goalKillInst(t, goalKillTpl(slot, grants, "", bounds, `{}`))
	if err != nil {
		t.Fatal(err)
	}
	l := g["bounds"].([]any)
	if len(l) != 1 || goalKillAt(t, l, 0, "bid") != "b2" {
		t.Fatalf("a bound over a dropped grant is skipped and the next one kept, got %v", l)
	}
}

func TestGoalKillParseHumanAmount(t *testing.T) {
	minor := func(text string, exp int) string {
		r, err := GoalParseHumanAmount(text, exp, nil)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if r["ok"] != true {
			t.Fatalf("%q refused: %v", text, r["reason"])
		}
		return fmt.Sprint(r["minor"])
	}
	if got := minor("1,000.50", 2); got != "100050" {
		t.Fatalf("1,000.50 = %s", got)
	}
	if got := minor("9007199254740991", 0); got != "9007199254740991" {
		t.Fatalf("the largest safe amount is accepted, got %s", got)
	}
	r, err := GoalParseHumanAmount("1234,567.00", 2, nil)
	if err != nil || r["ok"] != false || r["reason"] != "malformed grouping" {
		t.Fatalf("a four-digit leading group is malformed, got %v %v", r, err)
	}
	r, err = GoalParseHumanAmount("9007199254740992", 0, nil)
	if err != nil || r["ok"] != false || r["reason"] != "out of range" {
		t.Fatalf("an amount past the safe maximum is out of range, got %v %v", r, err)
	}
	if _, err = GoalParseHumanAmount("1,2.345,67", 2, nil); err == nil {
		t.Fatal("a separator left inside the integer part must throw")
	}
}
