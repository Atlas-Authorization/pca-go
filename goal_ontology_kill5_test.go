package pca

import (
	"reflect"
	"testing"
)

func p4xOntFull(types, units, relations, verbs, tpl string) string {
	return `{"id":"o","version":1,"domain":"d","types":` + types + `,"units":` + units + `,"relations":` + relations + `,"verbs":` + verbs + `,"aliases":{},"templates":[` + tpl + `]}`
}

func p4xCheckFull(t *testing.T, ont string) []any {
	t.Helper()
	issues, err := GoalCheckOntology(goalKillParse(t, ont))
	if err != nil {
		t.Fatalf("check refused: %v", err)
	}
	return issues
}

const p4xTypesT = `[{"id":"t","id_prefix":"t_"}]`
const p4xUnits = `{"USD":{"kind":"money","exponent":2},"count":{"kind":"count"}}`
const p4xVerbsPay = `[{"id":"pay","effect":"irreversible","resource_type":"t","params":{"amount":{"kind":"money","ccys":["USD"]}}}]`

func TestP4xGoalOntologySetKeys(t *testing.T) {
	s := goalOntologyNewSet()
	s.add(1.0)
	s.add(2.0)
	s.add("a")
	if s.size() != 3 || !s.has(1.0) || !s.has(2.0) || s.has(3.0) || !s.has("a") {
		t.Fatalf("numbers are distinct keys: size %d", s.size())
	}
}

func TestP4xGoalOntologyIterPairs(t *testing.T) {
	cases := []struct {
		in   string
		want []any
	}{
		{"\xed\xa0\x80\xee\x80\x80", []any{"\xed\xa0\x80", ""}},
		{"\xed\xb0\x80\xed\xb0\x80", []any{"\xed\xb0\x80", "\xed\xb0\x80"}},
		{"\xed\xaf\xbf\xed\xbf\xbf", []any{"\U0010ffff"}},
	}
	for _, c := range cases {
		if got := goalOntologyIter(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("iter %q = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestP4xGoalOntologyOwnRefusesNull(t *testing.T) {
	if goalKillErr(func() { goalOntologyOwn(nil, "k") }) == nil {
		t.Fatal("null object")
	}
	if goalKillErr(func() { goalOntologyOwn(anlUndef, "k") }) == nil {
		t.Fatal("undefined object")
	}
}

func TestP4xGoalGoalCcyFromEitherSide(t *testing.T) {
	money := func(c string) string {
		return `{"k":"lit","v":{"k":"q","q":{"u":{"k":"money","ccy":"` + c + `"},"n":1}}}`
	}
	pr := `{"k":"param","path":"amount"}`
	left := goalKillParse(t, `{"grants":[{"cond":{"k":"cmp","op":"lte","l":`+money("EUR")+`,"r":`+pr+`}}],"prohibits":[],"escalateOn":[],"bounds":[]}`)
	if got := goalGoalCcy(left); got != "EUR" {
		t.Fatalf("left literal: %v", got)
	}
	right := goalKillParse(t, `{"grants":[{"cond":{"k":"cmp","op":"lte","l":`+pr+`,"r":`+money("GBP")+`}}],"prohibits":[],"escalateOn":[],"bounds":[]}`)
	if got := goalGoalCcy(right); got != "GBP" {
		t.Fatalf("right literal: %v", got)
	}
}

func TestP4xGoalOntologyParamTyCurrencyChoice(t *testing.T) {
	cases := []struct {
		ccys string
		ccy  any
		want any
	}{
		{`["EUR","GBP"]`, nil, "EUR"},
		{`["EUR","GBP"]`, "GBP", "GBP"},
		{`["EUR","GBP"]`, "JPY", "EUR"},
		{`["EUR","USD"]`, "JPY", "USD"},
		{`["EUR","USD"]`, nil, "USD"},
	}
	for _, c := range cases {
		p := goalKillParse(t, `{"kind":"money","ccys":`+c.ccys+`}`)
		u := goalOntologyParamTy(p, c.ccy)["u"].(map[string]any)
		if u["ccy"] != c.want {
			t.Errorf("%s %v: got %v want %v", c.ccys, c.ccy, u["ccy"], c.want)
		}
	}
	p := goalKillParse(t, `{"kind":"money"}`)
	if u := goalOntologyParamTy(p, nil)["u"].(map[string]any); !anlIsUndef(u["ccy"]) {
		t.Fatalf("no currency list: %v", u["ccy"])
	}
}

func TestP4xGoalToIrOntologyOptsMustBeAnObject(t *testing.T) {
	o := goalKillParse(t, `{"verbs":[]}`)
	if goalKillErr(func() { goalToIrOntology(o, "x") }) == nil {
		t.Fatal("a string opts is refused")
	}
	if goalKillErr(func() { goalToIrOntology(o, nil) }) != nil {
		t.Fatal("no opts is fine")
	}
}

func TestP4xGoalCheckUnitExponentBounds(t *testing.T) {
	has := func(units string) bool {
		return goalKillHas(p4xCheckFull(t, p4xOntFull(p4xTypesT, units, `[]`, p4xVerbsPay, ``)), "unit_exponent", "", "")
	}
	if has(`{"USD":{"kind":"money","exponent":4},"count":{"kind":"count"}}`) {
		t.Fatal("exponent 4 is allowed")
	}
	if has(`{"USD":{"kind":"money","exponent":0},"count":{"kind":"count"}}`) {
		t.Fatal("exponent 0 is allowed")
	}
	if !has(`{"USD":{"kind":"money","exponent":5},"count":{"kind":"count"}}`) {
		t.Fatal("exponent 5 is refused")
	}
	if !has(`{"USD":{"kind":"money","exponent":1.5},"count":{"kind":"count"}}`) {
		t.Fatal("a fractional exponent is refused")
	}
}

func TestP4xGoalCheckSlotCurrencyEmptyNameUnit(t *testing.T) {
	units := `{"":{"kind":"money","exponent":2},"count":{"kind":"count"}}`
	slot := `{"name":"x","kind":"money","mandatory":true}`
	tpl := goalKillTpl(slot, goalKillGrantExact, "", "", `{}`)
	if goalKillHas(p4xCheckFull(t, p4xOntFull(p4xTypesT, units, `[]`, goalKillVerbsPay, tpl)), "slot_ccy", "", "") {
		t.Fatal("a slot without a currency reads the unit named by the empty string")
	}
	if !goalKillHas(p4xCheckFull(t, p4xOntFull(p4xTypesT, p4xUnits, `[]`, goalKillVerbsPay, tpl)), "slot_ccy", "template:tpl.x", "money slot currency is not a declared unit") {
		t.Fatal("without such a unit the slot currency is refused")
	}
}

func TestP4xGoalCheckRelationTargetType(t *testing.T) {
	types := `[{"id":"t","id_prefix":"t_"},{"id":"u","id_prefix":"u_"}]`
	rels := `[{"id":"r","from":"t","to":"u"}]`
	grant := `{"gid":"g","verb":"pay","res":{"k":"related","rel":"r","anchor":"t_1"},"cond":{"k":"true"}}`
	tpl := goalKillTpl("", grant, "", "", `{}`)
	issues := p4xCheckFull(t, p4xOntFull(types, p4xUnits, rels, p4xVerbsPay, tpl))
	if !goalKillHas(issues, "relation_type", "template:tpl.g", "relation target type differs from the verb resource type") {
		t.Fatalf("the relation target is not the verb's resource type: %v", issues)
	}
	rels = `[{"id":"r","from":"t","to":"t"}]`
	issues = p4xCheckFull(t, p4xOntFull(types, p4xUnits, rels, p4xVerbsPay, tpl))
	if goalKillHas(issues, "relation_type", "template:tpl.g", "") {
		t.Fatalf("a matching relation target is accepted: %v", issues)
	}
	if !goalKillHas(issues, "unbounded", "template:tpl.g", "non-read grant on a related set needs an aggregate bound") {
		t.Fatalf("a non-read related grant needs a bound: %v", issues)
	}
}

func TestP4xGoalCheckResourceIds(t *testing.T) {
	check := func(res string) []any {
		g := `{"gid":"g","verb":"look","res":` + res + `,"cond":{"k":"true"}}`
		return goalKillCheck(t, goalKillTpl("", g, "", "", `{}`))
	}
	if goalKillHas(check(`{"k":"oneof","ids":["t_1","$x"]}`), "resource_type", "", "") {
		t.Fatal("matching one_of members are accepted")
	}
	if !goalKillHas(check(`{"k":"oneof","ids":["t_1","z_2"]}`), "resource_type", "template:tpl.g", "one_of member has the wrong type prefix") {
		t.Fatal("a one_of member with the wrong prefix is refused")
	}
	if !goalKillHas(check(`{"k":"exact","id":"z_1"}`), "resource_type", "template:tpl.g", "exact resource id has the wrong type prefix") {
		t.Fatal("an exact id with the wrong prefix is refused")
	}
	if goalKillHas(check(`{"k":"exact","id":"t_1"}`), "resource_type", "", "") || goalKillHas(check(`{"k":"exact","id":"$h"}`), "resource_type", "", "") {
		t.Fatal("a matching or hole id is accepted")
	}
}

func TestP4xGoalCheckGrantStructure(t *testing.T) {
	dup := `{"gid":"g","verb":"look","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}},{"gid":"g","verb":"look","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}}`
	if !goalKillHas(goalKillCheck(t, goalKillTpl("", dup, "", "", `{}`)), "dup_gid", "template:tpl", "duplicate grant id") {
		t.Fatal("duplicate grant ids")
	}
	if goalKillHas(goalKillCheck(t, goalKillTpl("", goalKillGrantExact, "", "", `{}`)), "dup_gid", "", "") {
		t.Fatal("one grant is not a duplicate")
	}
	// an unknown verb does not stop the checks of the grants after it
	grants := `{"gid":"g1","verb":"nope","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}},{"gid":"g2","verb":"look","res":{"k":"any"},"cond":{"k":"true"}}`
	issues := goalKillCheck(t, goalKillTpl("", grants, "", "", `{}`))
	if !goalKillHas(issues, "grant_verb", "template:tpl.g1", "") || !goalKillHas(issues, "unbounded", "template:tpl.g2", "wildcard resource in a template") {
		t.Fatalf("%v", issues)
	}
	// a wildcard on a non-read verb is refused
	anyPay := `{"gid":"g","verb":"pay","res":{"k":"any"},"cond":{"k":"true"}}`
	if !goalKillHas(goalKillCheck(t, goalKillTpl("", anyPay, "", "", `{}`)), "unbounded", "template:tpl.g", "wildcard resource in a template") {
		t.Fatal("wildcard on a non-read verb")
	}
}

func TestP4xGoalCheckCondThroughNot(t *testing.T) {
	bad := `{"k":"cmp","op":"eq","l":{"k":"lit","v":{"k":"s","s":"a"}},"r":{"k":"slot","slot":"x"}}`
	issues := goalKillCheck(t, goalKillTpl("", k7xGrant(`{"k":"not","c":`+bad+`}`), "", "", `{}`))
	if !goalKillHas(issues, "cond_param", "template:tpl.g", "left side of a comparison") {
		t.Fatalf("a negated comparison is checked: %v", issues)
	}
}

func TestP4xGoalCheckSlotKindsAgainstParameter(t *testing.T) {
	cases := []struct {
		path, slot, op string
		bad            bool
	}{
		{"memo", `{"name":"x","kind":"text","mandatory":true}`, "eq", false},
		{"memo", `{"name":"x","kind":"text_list","mandatory":true}`, "in", false},
		{"memo", `{"name":"x","kind":"enum","values":["a"],"mandatory":true}`, "eq", true},
		{"tag", `{"name":"x","kind":"enum","values":["a"],"mandatory":true}`, "eq", false},
		{"tag", `{"name":"x","kind":"enum_list","values":["a"],"mandatory":true}`, "in", false},
		{"tag", `{"name":"x","kind":"text","mandatory":true}`, "eq", true},
		{"who", `{"name":"x","kind":"id","of":"t","mandatory":true}`, "eq", false},
		{"who", `{"name":"x","kind":"id_list","of":"t","mandatory":true}`, "in", false},
		{"who", `{"name":"x","kind":"enum","values":["a"],"mandatory":true}`, "eq", true},
		{"amount", `{"name":"x","kind":"money","ccy":"USD","mandatory":true}`, "lte", false},
		{"amount", `{"name":"x","kind":"count","mandatory":true}`, "lte", true},
	}
	for _, c := range cases {
		cond := `{"k":"cmp","op":"` + c.op + `","l":{"k":"param","path":"` + c.path + `"},"r":{"k":"slot","slot":"x"}}`
		issues := goalKillCheck(t, goalKillTpl(c.slot, k7xGrant(cond), "", "", `{}`))
		if got := goalKillHas(issues, "cond_type", "template:tpl.g", "does not type-check"); got != c.bad {
			t.Errorf("%s vs %s: type-check issue %v, want %v (%v)", c.path, c.slot, got, c.bad, issues)
		}
	}
}

func TestP4xGoalCheckMoneySlotWithoutCurrencyReadsEmptyName(t *testing.T) {
	verbs := `[{"id":"pay","effect":"irreversible","resource_type":"t","params":{"amount":{"kind":"money","ccys":[""]}}}]`
	slot := `{"name":"x","kind":"money","mandatory":true}`
	cond := `{"k":"cmp","op":"lte","l":{"k":"param","path":"amount"},"r":{"k":"slot","slot":"x"}}`
	o := goalKillParse(t, goalKillOnt(verbs, goalKillTpl(slot, k7xGrant(cond), "", "", `{}`)))
	issues, err := GoalCheckOntology(o)
	if err != nil {
		t.Fatal(err)
	}
	if goalKillHas(issues, "cond_unit", "", "") {
		t.Fatalf("the slot without a currency probes the empty name: %v", issues)
	}
}

func TestP4xGoalCheckLiteralConditionShapes(t *testing.T) {
	lit := func(v string) string { return `{"k":"lit","v":` + v + `}` }
	s := `{"k":"s","s":"a"}`
	check := func(path, op, rhs string) []any {
		return goalKillCheck(t, goalKillTpl("", k7xGrant(k7xCmp(op, path, rhs)), "", "", `{}`))
	}
	if !goalKillHas(check("memo", "eq", lit(`{"k":"set","items":[`+s+`]}`)), "cond_type", "template:tpl.g", "a literal set pairs with in/nin") {
		t.Fatal("a literal set with eq")
	}
	if !goalKillHas(check("memo", "in", lit(s)), "cond_type", "template:tpl.g", "in/nin needs a list") {
		t.Fatal("a scalar with in")
	}
	if !goalKillHas(check("memo", "eq", `{"k":"param","path":"memo"}`), "cond_term", "template:tpl.g", "unsupported right-hand term") {
		t.Fatal("an unsupported right-hand term")
	}
	count := `{"k":"q","q":{"u":{"k":"count"},"n":1}}`
	if !goalKillHas(check("amount", "lte", lit(count)), "cond_type", "template:tpl.g", "literal kind differs from the parameter kind") {
		t.Fatal("a quantity of another kind")
	}
	if !goalKillHas(check("memo", "in", lit(`{"k":"set","items":[{"k":"set","items":[]}]}`)), "cond_type", "template:tpl.g", "nested literal set") {
		t.Fatal("a nested literal set")
	}
	if !goalKillHas(check("amount", "eq", lit(s)), "cond_type", "template:tpl.g", "literal kind differs from the parameter kind") {
		t.Fatal("a string literal against a money parameter")
	}
}

func TestP4xGoalSlotLitsEnumAndTextLists(t *testing.T) {
	o := goalKillParse(t, `{"types":[]}`)
	enum := goalKillParse(t, `{"kind":"enum_list","values":["a","b"]}`)
	if got := goalSlotLits(o, enum, goalKillParse(t, `["a","b"]`)); !reflect.DeepEqual(got, []any{goalOntologySv("a"), goalOntologySv("b")}) {
		t.Fatalf("members: %v", got)
	}
	if got := goalSlotLits(o, enum, goalKillParse(t, `["a","c"]`)); got != "ill-typed" {
		t.Fatalf("a non-member: %v", got)
	}
	noVals := goalKillParse(t, `{"kind":"enum_list"}`)
	if got := goalSlotLits(o, noVals, goalKillParse(t, `["a"]`)); got != "ill-typed" {
		t.Fatalf("no declared values: %v", got)
	}
	text := goalKillParse(t, `{"kind":"text_list"}`)
	if got := goalSlotLits(o, text, goalKillParse(t, `["a"]`)); !reflect.DeepEqual(got, []any{goalOntologySv("a")}) {
		t.Fatalf("a one-character member: %v", got)
	}
	for _, bad := range []string{`[""]`, `[5]`, `["ﬁ"]`, `["a​"]`, `[]`} {
		if got := goalSlotLits(o, text, goalKillParse(t, bad)); got != "ill-typed" {
			t.Errorf("%s: %v", bad, got)
		}
	}
}

func TestP4xGoalSlotLitsInstantMaximumIsNotComparedToTheInstant(t *testing.T) {
	o := goalKillParse(t, `{"types":[]}`)
	s := goalKillParse(t, `{"kind":"instant","max":0}`)
	got := goalSlotLits(o, s, goalKillParse(t, `{"epoch_ms":100}`))
	if _, isList := got.([]any); !isList {
		t.Fatalf("an instant is not capped by max: %v", got)
	}
	c := goalKillParse(t, `{"kind":"count","max":5}`)
	if got := goalSlotLits(o, c, goalKillParse(t, `{"n":6}`)); got != "above the template maximum" {
		t.Fatalf("%v", got)
	}
	if got := goalSlotLits(o, c, goalKillParse(t, `{"n":"x"}`)); got != "ill-typed" {
		t.Fatalf("%v", got)
	}
}

func TestP4xGoalOntologyQuantityKindsAreExclusive(t *testing.T) {
	inst := goalKillParse(t, `{"kind":"instant"}`)
	if q := goalOntologyQuantityOf(inst, goalKillParse(t, `{"ms":5}`)); q != nil {
		t.Fatalf("ms is a duration member: %v", q)
	}
	dur := goalKillParse(t, `{"kind":"duration"}`)
	if q := goalOntologyQuantityOf(dur, goalKillParse(t, `{"ms":5}`)); q == nil || q["n"] == nil {
		t.Fatalf("a duration: %v", q)
	}
	if q := goalOntologyQuantityOf(dur, goalKillParse(t, `{"ms":-1}`)); q != nil {
		t.Fatalf("a negative duration: %v", q)
	}
	if q := goalOntologyQuantityOf(dur, goalKillParse(t, `{}`)); q != nil {
		t.Fatalf("no ms: %v", q)
	}
}
