package pca

import (
	"testing"
)

func k7xGrant(cond string) string {
	return `{"gid":"g","verb":"pay","res":{"k":"exact","id":"t_1"},"cond":` + cond + `}`
}

func k7xCmp(op, path, rhs string) string {
	return `{"k":"cmp","op":"` + op + `","l":{"k":"param","path":"` + path + `"},"r":` + rhs + `}`
}

func TestK7xCheckCondBothBranchesOfAnd(t *testing.T) {
	bad := `{"k":"cmp","op":"eq","l":{"k":"lit","v":{"k":"s","s":"a"}},"r":{"k":"slot","slot":"x"}}`
	for _, k := range []string{"and", "or"} {
		issues := goalKillCheck(t, goalKillTpl("", k7xGrant(`{"k":"`+k+`","a":{"k":"true"},"b":`+bad+`}`), "", "", `{}`))
		if !goalKillHas(issues, "cond_param", "template:tpl.g", "left side of a comparison") {
			t.Fatalf("%s: the right operand is checked too: %v", k, issues)
		}
	}
}

func TestK7xCheckCondOrderingOperators(t *testing.T) {
	lit := `{"k":"lit","v":{"k":"s","s":"a"}}`
	for _, op := range []string{"lt", "lte", "gt", "gte"} {
		issues := goalKillCheck(t, goalKillTpl("", k7xGrant(k7xCmp(op, "memo", lit)), "", "", `{}`))
		if !goalKillHas(issues, "cond_order", "template:tpl.g", "ordering on a text/enum/id parameter") {
			t.Fatalf("%s on a text parameter is refused: %v", op, issues)
		}
	}
	issues := goalKillCheck(t, goalKillTpl("", k7xGrant(k7xCmp("eq", "memo", lit)), "", "", `{}`))
	if goalKillHas(issues, "cond_order", "", "") {
		t.Fatalf("eq is not an ordering: %v", issues)
	}
}

func TestK7xCheckCondEmptyLiteralSet(t *testing.T) {
	rhs := `{"k":"lit","v":{"k":"set","items":[]}}`
	issues := goalKillCheck(t, goalKillTpl("", k7xGrant(k7xCmp("in", "memo", rhs)), "", "", `{}`))
	if !goalKillHas(issues, "cond_type", "template:tpl.g", "empty literal list") {
		t.Fatalf("an empty literal list is refused: %v", issues)
	}
	rhs = `{"k":"lit","v":{"k":"set","items":[{"k":"s","s":"a"}]}}`
	issues = goalKillCheck(t, goalKillTpl("", k7xGrant(k7xCmp("in", "memo", rhs)), "", "", `{}`))
	if goalKillHas(issues, "cond_type", "", "empty literal list") {
		t.Fatalf("a non-empty list is not empty: %v", issues)
	}
}

func TestK7xCheckCondLiteralCurrency(t *testing.T) {
	money := func(ccy string) string {
		return `{"k":"lit","v":{"k":"q","q":{"u":{"k":"money","ccy":"` + ccy + `"},"n":1}}}`
	}
	issues := goalKillCheck(t, goalKillTpl("", k7xGrant(k7xCmp("lte", "amount", money("USD"))), "", "", `{}`))
	if goalKillHas(issues, "cond_unit", "", "") {
		t.Fatalf("an accepted currency is not reported: %v", issues)
	}
	issues = goalKillCheck(t, goalKillTpl("", k7xGrant(k7xCmp("lte", "amount", money("EUR"))), "", "", `{}`))
	if !goalKillHas(issues, "cond_unit", "template:tpl.g", "literal currency is not accepted by the parameter") {
		t.Fatalf("an unaccepted currency is reported: %v", issues)
	}
}

func TestK7xInstantiateCurrencyHintFromLeftLiteral(t *testing.T) {
	grant := `{"gid":"g","verb":"v","res":{"k":"exact","id":"t_1"},"cond":{"k":"cmp","op":"gte","l":{"k":"lit","v":{"k":"q","q":{"u":{"k":"money","ccy":"EUR"},"n":100}}},"r":{"k":"param","path":"amount"}}}`
	g, err := goalKillInst(t, goalKillTpl("", grant, "", "", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if c := goalKillAt(t, g["grants"], 0, "cond", "r", "ty", "u", "ccy"); c != "EUR" {
		t.Fatalf("the left literal's currency types the parameter, got %v", c)
	}
}

func TestK7xInstantiateProhibitByEffectClassTypesFromThatVerb(t *testing.T) {
	prohibit := `{"pid":"p","target":{"k":"effect","cls":"irreversible"},"res":{"k":"any","reason":"x"},"cond":{"k":"cmp","op":"lte","l":{"k":"param","path":"amount"},"r":{"k":"lit","v":{"k":"q","q":{"u":{"k":"money","ccy":"USD"},"n":1}}}}}`
	g, err := goalKillInst(t, goalKillTpl("", "", prohibit, "", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if k := goalKillAt(t, g["prohibits"], 0, "cond", "l", "ty", "u", "k"); k != "money" {
		t.Fatalf("the verb of the targeted effect class types the parameter, got %v", k)
	}
}

func TestK7xInstantiateBoundTypedByFirstOverGrantsVerb(t *testing.T) {
	grants := `{"gid":"g1","verb":"u","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}},{"gid":"g2","verb":"v","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}}`
	bounds := `{"bid":"b","agg":"sum","param":"amount","over":["g2"],"cap":{"u":{"k":"money","ccy":"USD"},"n":100},"onExceed":"deny"}`
	g, err := goalKillInst(t, goalKillTpl("", grants, "", bounds, `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if k := goalKillAt(t, g["bounds"], 0, "value", "ty", "u", "k"); k != "money" {
		t.Fatalf("the bound's parameter is typed by the verb of its own grant, got %v", k)
	}
}
