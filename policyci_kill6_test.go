package pca

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP8xPolicyCiEnvelopeNeedsCaveats(t *testing.T) {
	env := map[string]any{"goal_commit": "g", "predicates": []any{}, "caveats": []any{}, "agent_binding": map[string]any{}, "risk_policy": map[string]any{}}
	if !PolicyCiIsEnvelope(env) {
		t.Fatal("the full envelope is one")
	}
	delete(env, "caveats")
	if PolicyCiIsEnvelope(env) {
		t.Fatal("an envelope without caveats is not one")
	}
}

func TestP8xPolicyCiRuntimeCaveatsSkipNonObjects(t *testing.T) {
	got := pciRuntimeCaveats([]any{"junk", map[string]any{"type": "rate"}})
	if len(got) != 1 || got[0].(map[string]any)["type"] != "rate" {
		t.Fatalf("%v", got)
	}
}

func p8xCond(field, op string, v any) map[string]any {
	return map[string]any{"field": field, "op": op, "value": v}
}

func TestP8xPolicyCiNonBindingScanContinuesPastSkips(t *testing.T) {
	// a non-finite value is skipped, the scan goes on
	got := pciNonBindingConditions([]any{p8xCond("f", "gt", 1.0), p8xCond("f", "gt", "x"), p8xCond("f", "gt", 5.0)}, 0)
	if len(got) != 1 {
		t.Fatalf("non-finite: %v", got)
	}
	// a field with a single bound is skipped, the next field is still scanned
	got = pciNonBindingConditions([]any{p8xCond("a", "gt", 1.0), p8xCond("g", "gt", 1.0), p8xCond("g", "gt", 5.0)}, 0)
	if len(got) != 1 || got[0].(map[string]any)["where"] != "predicates[0].where[1]" {
		t.Fatalf("single bound: %v", got)
	}
	// an empty (unsatisfiable) field reports nothing here and does not stop the scan
	got = pciNonBindingConditions([]any{p8xCond("f", "gt", 5.0), p8xCond("f", "lt", 3.0), p8xCond("f", "lt", 2.0), p8xCond("g", "gt", 1.0), p8xCond("g", "gt", 5.0)}, 0)
	if len(got) != 1 || got[0].(map[string]any)["where"] != "predicates[0].where[3]" {
		t.Fatalf("empty interval: %v", got)
	}
}

func TestP8xPolicyCiRedundantCaveatSkipsNonObjectsAndKeepsScanning(t *testing.T) {
	got := pciRuleRedundantCaveat(map[string]any{"caveats": []any{"x", "x"}, "predicates": []any{}})
	if len(got) != 0 {
		t.Fatalf("two identical non-object caveats are not duplicates: %v", got)
	}
	dead := map[string]any{"verb": "x", "where": []any{p8xCond("f", "gt", 5.0), p8xCond("f", "lt", 3.0)}}
	got = pciRuleRedundantCaveat(map[string]any{"caveats": []any{}, "predicates": []any{"junk", map[string]any{"verb": "y"}, dead}})
	if len(got) != 1 || got[0].(map[string]any)["where"] != "predicates[2]" {
		t.Fatalf("%v", got)
	}
}

func TestP8xPolicyCiReadTextKeepsAbsolutePaths(t *testing.T) {
	file := filepath.Join(t.TempDir(), "abs.json")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := pciReadText(t.TempDir(), file)
	if err != nil || got != "{}" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestP8xPolicyCiLintFileReportsAnUnreadableFile(t *testing.T) {
	fs := pciLintFile(t.TempDir(), "missing.json", anlUndef)
	if len(fs) != 1 {
		t.Fatalf("%v", fs)
	}
	m, _ := fs[0].(map[string]any)["message"].(string)
	if !strings.HasPrefix(m, "cannot read file: ENOENT") {
		t.Fatalf("%q", m)
	}
}

func TestP8xPolicyCiTestCommandNamesTheExpectedClause(t *testing.T) {
	policy := pckJSON(t, pckReadAll)
	tests := pckJSON(t, `{"kind":"pca-policy-tests","cases":[{"name":"c1","action":{"verb":"read","resource":"x"},"expect":"nope","decidedBy":"zzz"}]}`)
	r, err := PolicyCiTestCommand(policy, tests, nil)
	if err != nil {
		t.Fatal(err)
	}
	lines := r["lines"].([]any)
	if len(lines) == 0 || !strings.HasPrefix(lines[0].(string), "FAIL c1: expected nope by zzz, got ") {
		t.Fatalf("%v", lines)
	}
}
