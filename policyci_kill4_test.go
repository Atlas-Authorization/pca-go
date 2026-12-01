package pca

import (
	"fmt"
	"strings"
	"testing"
)

func n7zHop(verb string) map[string]any {
	return map[string]any{"predicates": []any{map[string]any{"verb": verb, "resource": "*"}}, "caveats": []any{}}
}

// An attenuated hop does not end the walk: a later hop that escalates is still reported.
func TestN7zPolicyCiEscalationChecksEveryHop(t *testing.T) {
	out := pciRulePrivilegeEscalation([]any{n7zHop("x"), n7zHop("x"), n7zHop("y")}, map[string]any{})
	found := false
	for _, f := range out {
		m := f.(map[string]any)
		if m["rule"] == "privilege-escalation" && m["severity"] == "error" && m["where"] == "hop[2]" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no escalation at hop 2: %v", out)
	}
}

// A rule that panics becomes an internal-error finding, not silence.
func TestN7zPolicyCiGuardedReportsAPanickingRule(t *testing.T) {
	out := pciGuarded("probe", func() []any { panic("boom") })
	if len(out) != 1 {
		t.Fatalf("%v", out)
	}
	f := out[0].(map[string]any)
	if f["rule"] != "internal-error" || f["severity"] != "error" || f["message"] != "rule probe could not run: boom" {
		t.Fatalf("%v", f)
	}
}

// A bare policy without caveats gets an empty (non-nil) caveat list.
func TestN7zPolicyCiBarePolicyHasEmptyCaveatList(t *testing.T) {
	r := PolicyCiNormalizePolicyInput(map[string]any{"predicates": []any{}})
	p, _ := r["policy"].(map[string]any)
	c, ok := p["caveats"].([]any)
	if r["ok"] != true || !ok || c == nil || len(c) != 0 {
		t.Fatalf("%v", r)
	}
}

// A finding whose where is null prints no location.
func TestN7zPolicyCiTextPrintSkipsANullWhere(t *testing.T) {
	var lines []string
	pciPrintText([]any{map[string]any{"label": "p", "findings": []any{
		map[string]any{"rule": "r", "severity": "warn", "message": "m", "where": nil}}}}, true, func(s string) { lines = append(lines, s) })
	if len(lines) != 1 || lines[0] != "  WARN  r: m" {
		t.Fatalf("%q", lines)
	}
}

// --max-exposure-increase lets a rise up to that amount through, and no further.
func TestN7zPolicyCiDiffMaxExposureIncrease(t *testing.T) {
	dir := pckSetup(t, map[string]string{"old.json": pck3PolicyDoc("amount", 10, false), "new.json": pck3PolicyDoc("amount", 20, false)})
	if code, out := pckRun(t, dir, "diff", "old.json", "new.json", "--allow-widen", "--verb", "pay", "--max-exposure-increase", "10"); code != 0 {
		t.Errorf("a rise of 10 under an allowance of 10: %d %q", code, out)
	}
	if code, out := pckRun(t, dir, "diff", "old.json", "new.json", "--allow-widen", "--verb", "pay", "--max-exposure-increase", "9"); code != 1 || !pckHas(out, "FAIL: max exposure rises by 10") {
		t.Errorf("a rise of 10 under an allowance of 9: %d %q", code, out)
	}
	if code, out := pckRun(t, dir, "diff", "old.json", "new.json", "--allow-widen", "--verb", "pay"); code != 1 {
		t.Errorf("no allowance: %d %q", code, out)
	}
}

// Without --verb no exposure is computed, even for a policy that admits every verb.
func TestN7zPolicyCiDiffWithoutVerbHasNoExposure(t *testing.T) {
	doc := func(n int) string {
		return fmt.Sprintf(`{"predicates":[{"verb":"*","resource":"*","where":[{"field":"action.params.amount","op":"lte","value":%d}]}],"caveats":[]}`, n)
	}
	dir := pckSetup(t, map[string]string{"old.json": doc(10), "new.json": doc(20)})
	_, out := pckRun(t, dir, "diff", "old.json", "new.json", "--allow-widen")
	if pckHas(out, "max exposure") {
		t.Errorf("%q", out)
	}
}

// A schema file given to lint is applied to the policy.
func TestN7zPolicyCiLintAppliesTheSchema(t *testing.T) {
	dir := pckSetup(t, map[string]string{"p.json": pckReadAll, "schema.json": `{"verbs":[{"verb":"other","params":{}}]}`})
	_, out := pckRun(t, dir, "p.json", "--schema", "schema.json")
	if !pckHas(out, "undeclared-verb: verb 'read' is not declared by the schema") {
		t.Errorf("%q", out)
	}
}

// An inconclusive diff with nothing to show says so.
func TestN7zPolicyCiDiffNoWitnessFound(t *testing.T) {
	conds := []string{}
	for i := 0; i < 16; i++ {
		conds = append(conds, fmt.Sprintf(`{"field":"action.params.f%d","op":"gt","value":5}`, i))
	}
	doc := `{"predicates":[{"verb":"x","resource":"*","where":[` + strings.Join(conds, ",") + `]}],"caveats":[]}`
	dir := pckSetup(t, map[string]string{"a.json": doc, "b.json": doc})
	code, out := pckRun(t, dir, "diff", "a.json", "b.json")
	if code != 1 || !pckHas(out, "no witness found") || !pckHas(out, "FAIL: inconclusive: representative grid exceeded the bound") {
		t.Errorf("%d %q", code, out)
	}
}
