package pca

import (
	"strings"
	"testing"
)

func p4xCmpMoney(op, path, ccy string) string {
	return `{"k":"cmp","op":"` + op + `","l":{"k":"param","path":"` + path + `"},"r":{"k":"lit","v":{"k":"q","q":{"u":{"k":"money","ccy":"` + ccy + `"},"n":100}}}}`
}

func TestP4xGoalInstantiateHintFromRightLiteral(t *testing.T) {
	grant := `{"gid":"g","verb":"v","res":{"k":"exact","id":"t_1"},"cond":` + p4xCmpMoney("lte", "amount", "EUR") + `}`
	g, err := goalKillInst(t, goalKillTpl("", grant, "", "", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if c := goalKillAt(t, g["grants"], 0, "cond", "l", "ty", "u", "ccy"); c != "EUR" {
		t.Fatalf("the right literal's currency types the parameter, got %v", c)
	}
}

func TestP4xGoalInstantiateProhibitByVerbTypesFromThatVerb(t *testing.T) {
	prohibit := `{"pid":"p","target":{"k":"verb","verb":"v"},"res":{"k":"any","reason":"x"},"cond":` + p4xCmpMoney("lte", "amount", "USD") + `}`
	g, err := goalKillInst(t, goalKillTpl("", "", prohibit, "", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if k := goalKillAt(t, g["prohibits"], 0, "cond", "l", "ty", "u", "k"); k != "money" {
		t.Fatalf("a verb target types the parameter from that verb, got %v", k)
	}
}

func TestP4xGoalInstantiateProhibitOverAHoleWidens(t *testing.T) {
	slot := `{"name":"s","kind":"count","mandatory":true}`
	cond := `{"k":"cmp","op":"lte","l":{"k":"param","path":"amount"},"r":{"k":"slot","slot":"s"}}`
	prohibit := `{"pid":"p","target":{"k":"verb","verb":"u"},"res":{"k":"exact","id":"t_1"},"cond":` + cond + `}`
	g, err := goalKillInst(t, goalKillTpl(slot, "", prohibit, "", `{}`))
	if err != nil {
		t.Fatalf("a prohibit over an unfilled slot is widened, not refused: %v", err)
	}
	if k := goalKillAt(t, g["prohibits"], 0, "res", "k"); k != "any" {
		t.Fatalf("res: %v", k)
	}
	if r := goalKillAt(t, g["prohibits"], 0, "res", "reason"); r != "hole" {
		t.Fatalf("reason: %v", r)
	}
	if k := goalKillAt(t, g["prohibits"], 0, "cond", "k"); k != "true" {
		t.Fatalf("cond: %v", k)
	}
}

func TestP4xGoalInstantiateBoundTypedByFirstGrantOfTheId(t *testing.T) {
	grants := `{"gid":"g","verb":"u","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}},{"gid":"g","verb":"v","res":{"k":"exact","id":"t_2"},"cond":{"k":"true"}}`
	bounds := `{"bid":"b","agg":"sum","param":"amount","over":["g"],"cap":{"u":{"k":"count"},"n":100},"onExceed":"deny"}`
	g, err := goalKillInst(t, goalKillTpl("", grants, "", bounds, `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if k := goalKillAt(t, g["bounds"], 0, "value", "ty", "u", "k"); k != "count" {
		t.Fatalf("the first grant with the id types the bound's parameter, got %v", k)
	}
}

func TestP4xGoalInstantiateBoundCurrencyHintFromCap(t *testing.T) {
	grants := `{"gid":"g","verb":"v","res":{"k":"exact","id":"t_1"},"cond":{"k":"true"}}`
	bounds := `{"bid":"b","agg":"sum","param":"amount","over":["g"],"cap":{"u":{"k":"money","ccy":"EUR"},"n":100},"onExceed":"deny"}`
	g, err := goalKillInst(t, goalKillTpl("", grants, "", bounds, `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if c := goalKillAt(t, g["bounds"], 0, "value", "ty", "u", "ccy"); c != "EUR" {
		t.Fatalf("the cap's currency types the bound's parameter, got %v", c)
	}
}

func TestP4xGoalInstantiateIdFromANonIdSlotIsAKeyError(t *testing.T) {
	slot := `{"name":"m","kind":"count","mandatory":true}`
	grant := `{"gid":"g","verb":"u","res":{"k":"exact","id":"$m"},"cond":{"k":"true"}}`
	o := goalKillParse(t, goalKillOnt(goalKillVerbsUV, goalKillTpl(slot, grant, "", "", `{}`)))
	_, err := GoalInstantiateTemplate(o, "tpl", goalKillParse(t, `{"m":{"n":1}}`), goalKillParse(t, `{"principal":"p","nl":""}`))
	if err == nil || !strings.Contains(err.Error(), "KeyError: s") {
		t.Fatalf("a quantity has no id text, got %v", err)
	}
}

func TestP4xGoalParseHumanAmountLeadingZeros(t *testing.T) {
	r, err := GoalParseHumanAmount("00000000000000001", 0, nil)
	if err != nil || r["ok"] != true || r["minor"] != goalNum(1) {
		t.Fatalf("leading zeros do not count towards the range: %v %v", r, err)
	}
	r, err = GoalParseHumanAmount("0", 2, nil)
	if err != nil || r["ok"] != true || r["minor"] != goalNum(0) {
		t.Fatalf("zero: %v %v", r, err)
	}
}

func TestP4xGoalCheckAliasKeyAlreadyNormalizedNonAscii(t *testing.T) {
	ont := strings.Replace(p4xOntFull(p4xTypesT, p4xUnits, `[]`, p4xVerbsPay, ``), `"aliases":{}`, `"aliases":{"é":"pay"}`, 1)
	if issues := p4xCheckFull(t, ont); goalKillHas(issues, "alias_key", "", "") {
		t.Fatalf("a composed lower-case letter is already normalized: %v", issues)
	}
	ont = strings.Replace(p4xOntFull(p4xTypesT, p4xUnits, `[]`, p4xVerbsPay, ``), `"aliases":{}`, `"aliases":{"E":"pay"}`, 1)
	if issues := p4xCheckFull(t, ont); !goalKillHas(issues, "alias_key", "E", "alias key is not in normalized form") {
		t.Fatalf("an upper-case key is not normalized: %v", issues)
	}
}
