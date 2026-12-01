package pca

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	pckReadAll = `{"predicates":[{"verb":"read","resource":"*"}],"caveats":[]}`
	pckBounded = `{"predicates":[{"verb":"x","resource":"*","where":[{"field":"action.params.n","op":"gt","value":5}]}],"caveats":[]}`
	pckTraffic = `[{"verb":"x","resource":"r","params":{"n":100}}]`
)

func pckSetup(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func pckRun(t *testing.T, dir string, argv ...string) (int, []string) {
	t.Helper()
	var out []string
	code, err := pciRun(argv, func(s string) { out = append(out, s) }, dir)
	if err != nil {
		t.Fatal(err)
	}
	return code, out
}

func pckHas(out []string, part string) bool {
	for _, l := range out {
		if strings.Contains(l, part) {
			return true
		}
	}
	return false
}

// a 64-bit binary literal whose digit-by-digit float value differs from the exactly parsed one: only the uint64 path is right
func TestPolicyCiKill2BinaryLiteralUsesTheExactSixtyFourBitPath(t *testing.T) {
	s := "1110101100000011111010010110111110110000010000101010011000101111"
	u, err := strconv.ParseUint(s, 2, 64)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := pciFlagNumber(map[string]any{"k": "0b" + s}, "k")
	if !ok || got != float64(u) {
		t.Fatalf("got %v %v, want %v", got, ok, float64(u))
	}
}

func TestPolicyCiKill2AuthoringMissingFileIsUnusableInput(t *testing.T) {
	dir := pckSetup(t, map[string]string{"a.json": pckReadAll})
	code, out := pckRun(t, dir, "diff", "a.json", "missing.json")
	if code != 2 || len(out) != 1 || out[0] != "missing.json: ENOENT: no such file or directory, open 'missing.json'" {
		t.Fatalf("%d %q", code, out)
	}
	code, out = pckRun(t, dir, "diff", "missing.json", "a.json")
	if code != 2 || len(out) != 1 || !strings.HasPrefix(out[0], "missing.json: ENOENT") {
		t.Fatalf("%d %q", code, out)
	}
}

func TestPolicyCiKill2AuthoringFlagErrors(t *testing.T) {
	dir := pckSetup(t, map[string]string{"a.json": pckReadAll, "b.json": pckReadAll})
	if code, out := pckRun(t, dir, "diff", "a.json", "b.json", "--verb"); code != 2 || len(out) != 1 || out[0] != "--verb expects a value" {
		t.Fatalf("%d %q", code, out)
	}
	if code, out := pckRun(t, dir, "diff", "a.json", "b.json", "--window-secs", "abc"); code != 2 || len(out) != 1 || out[0] != "--window-secs expects a number, got 'abc'" {
		t.Fatalf("%d %q", code, out)
	}
	if code, out := pckRun(t, dir, "diff", "a.json", "b.json", "--bogus"); code != 2 || len(out) != 1 || out[0] != "unknown option '--bogus'" {
		t.Fatalf("%d %q", code, out)
	}
	if code, out := pckRun(t, dir, "diff", "a.json"); code != 2 || len(out) != 2 || out[0] != "error: diff takes exactly two files" || out[1] != PolicyCiHelp {
		t.Fatalf("%d %q", code, out)
	}
}

func TestPolicyCiKill2TestCommandRequireDigestFlag(t *testing.T) {
	dir := pckSetup(t, map[string]string{"p.json": pckReadAll, "t.json": `{"kind":"pca-policy-tests","cases":[]}`})
	const differs = " the policy differs from the one the examples were confirmed against"
	code, out := pckRun(t, dir, "test", "p.json", "t.json")
	if code != 0 || strings.Join(out, "|") != "note:"+differs+"|0/0 examples PASS" {
		t.Fatalf("without the flag: %d %q", code, out)
	}
	code, out = pckRun(t, dir, "test", "p.json", "t.json", "--require-digest")
	if code != 1 || strings.Join(out, "|") != "FAIL:"+differs+"|0/0 examples FAIL" {
		t.Fatalf("with the flag: %d %q", code, out)
	}
}

func TestPolicyCiKill2TestCommandReadsPolicyThenTests(t *testing.T) {
	dir := pckSetup(t, map[string]string{"p.json": pckReadAll, "t.json": `{"kind":"pca-policy-tests","cases":[]}`})
	if code, out := pckRun(t, dir, "test", "t.json", "p.json"); code != 2 || len(out) != 1 || !strings.HasPrefix(out[0], "policy: ") {
		t.Fatalf("swapped files: %d %q", code, out)
	}
	if code, out := pckRun(t, dir, "test", "p.json", "p.json"); code != 2 || len(out) != 1 || out[0] != "tests: not a pca-policy-tests document" {
		t.Fatalf("policy as tests: %d %q", code, out)
	}
}

func TestPolicyCiKill2CoverageFlagsReachTheGate(t *testing.T) {
	dir := pckSetup(t, map[string]string{"p.json": pckBounded, "tr.json": pckTraffic})
	for _, c := range []struct{ args []string; want string }{
		{[]string{"--min-clauses", "2"}, "clause coverage"},
		{[]string{"--min-boundaries", "2"}, "boundary coverage"},
		{[]string{"--min-mutation", "2"}, "mutation score"},
		{[]string{"--max-survivors", "-1"}, "surviving mutants > -1"},
	} {
		code, out := pckRun(t, dir, append([]string{"coverage", "p.json", "tr.json"}, c.args...)...)
		if code != 1 || !pckHas(out, "FAIL: "+c.want) {
			t.Errorf("%v: %d %q", c.args, code, out)
		}
	}
}

// with no flag there is no limit: a policy that has surviving mutants must not fail for them
func TestPolicyCiKill2CoverageWithoutFlagsSetsNoLimit(t *testing.T) {
	p := PolicyCiToAnalyzerPolicy(pckJSON(t, pckBounded))["policy"]
	r := anlCoverage(p, pckJSON(t, pckTraffic), map[string]any{})
	if len(anlReqList(anlGet(anlGet(r, "mutants"), "survivors"))) == 0 {
		t.Fatal("setup: the traffic is expected to leave surviving mutants")
	}
	dir := pckSetup(t, map[string]string{"p.json": pckBounded, "tr.json": pckTraffic})
	code, out := pckRun(t, dir, "coverage", "p.json", "tr.json")
	if pckHas(out, "surviving mutants >") {
		t.Fatalf("a limit appeared without a flag: %d %q", code, out)
	}
}

func pckJSON(t *testing.T, s string) any {
	t.Helper()
	v, err := ParseJSONLenient([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestPolicyCiKill2LintRulesPinUnreadable(t *testing.T) {
	dir := pckSetup(t, map[string]string{"p.json": pckReadAll})
	code, out := pckRun(t, dir, "--lint-rules-pin", "nopin.json")
	if code != 1 || len(out) != 1 || out[0] != "FAIL — cannot read the lint rules pin: ENOENT: no such file or directory, open 'nopin.json'" {
		t.Fatalf("%d %q", code, out)
	}
	// with policy files too, the failed pin still fails the run
	code, out = pckRun(t, dir, "p.json", "--lint-rules-pin", "nopin.json")
	if code < 1 || len(out) == 0 || !strings.HasPrefix(out[0], "FAIL — cannot read the lint rules pin") {
		t.Fatalf("%d %q", code, out)
	}
}

func TestPolicyCiKill2SchemaFile(t *testing.T) {
	dir := pckSetup(t, map[string]string{"p.json": pckReadAll, "schema.json": `{}`})
	code, out := pckRun(t, dir, "p.json", "--schema", "noschema.json")
	if code != 2 || len(out) != 1 || out[0] != "noschema.json: ENOENT: no such file or directory, open 'noschema.json'" {
		t.Fatalf("a missing schema: %d %q", code, out)
	}
	code, out = pckRun(t, dir, "p.json", "--schema", "schema.json")
	if code == 2 || len(out) == 0 || out[0] == "" {
		t.Fatalf("a readable schema must be used, not refused: %d %q", code, out)
	}
}

func TestPolicyCiKill2IsEnvelopeNeedsEveryMember(t *testing.T) {
	full := func() map[string]any {
		return map[string]any{"goal_commit": "g", "predicates": []any{}, "caveats": []any{}, "agent_binding": map[string]any{}, "risk_policy": map[string]any{}}
	}
	if !PolicyCiIsEnvelope(full()) {
		t.Fatal("a complete envelope must be recognised")
	}
	for _, k := range []string{"goal_commit", "predicates", "caveats", "agent_binding", "risk_policy"} {
		m := full()
		delete(m, k)
		if PolicyCiIsEnvelope(m) {
			t.Errorf("an envelope without %s must not be recognised", k)
		}
	}
	if PolicyCiIsEnvelope("x") {
		t.Error("a string is not an envelope")
	}
}

func TestPolicyCiKill2DeclaredVerbsSkipsJunkAndDuplicates(t *testing.T) {
	got := pciDeclaredVerbs([]any{"junk", map[string]any{"verb": "x"}, map[string]any{"verb": "x"}, map[string]any{"verb": "*"}, map[string]any{"verb": "y"}})
	if strings.Join(got, ",") != "x,y" {
		t.Fatalf("%q", got)
	}
}

func TestPolicyCiKill2GateDescription(t *testing.T) {
	if s, ok := pciGateDescription(map[string]any{"caveats": []any{}}); ok || s != "" {
		t.Fatalf("no gate: %q %v", s, ok)
	}
	if s, ok := pciGateDescription(map[string]any{"caveats": []any{map[string]any{"type": "rate"}}}); !ok || s != "rate" {
		t.Fatalf("a rate gate: %q %v", s, ok)
	}
	if s, ok := pciGateDescription(map[string]any{"caveats": []any{}, "riskPolicy": map[string]any{"theta2": 0.5}}); !ok || s != "risk step-up (theta2 < 1)" {
		t.Fatalf("a risk gate: %q %v", s, ok)
	}
}

func TestPolicyCiKill2NonBindingConditionsSkipNonLeavesAndRefs(t *testing.T) {
	gt := func(v float64) map[string]any { return map[string]any{"field": "f", "op": "gt", "value": v} }
	got := pciNonBindingConditions([]any{"junk", gt(1), gt(5)}, 0)
	if len(got) != 1 {
		t.Fatalf("a junk entry must be skipped, not end the scan: %v", got)
	}
	f := got[0].(map[string]any)
	if f["where"] != "predicates[0].where[1]" || f["severity"] != "info" {
		t.Fatalf("%v", f)
	}
	ref := gt(1)
	ref["ref"] = "other"
	if got := pciNonBindingConditions([]any{ref, gt(5)}, 0); len(got) != 0 {
		t.Fatalf("a condition with a ref is not a numeric bound: %v", got)
	}
}

func TestPolicyCiKill2AnalyzerOptsOnlyCarryMaxCombinations(t *testing.T) {
	if got := pciAnalyzerOpts(map[string]any{"other": 1}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	if got := pciAnalyzerOpts(map[string]any{"maxCombinations": 7}); len(got) != 1 || got["maxCombinations"] != 7 {
		t.Fatalf("%v", got)
	}
}

func TestPolicyCiKill2CoverageSurvivorKillerSuffix(t *testing.T) {
	p := PolicyCiToAnalyzerPolicy(pckJSON(t, pckBounded))["policy"]
	r := anlCoverage(p, pckJSON(t, pckTraffic), map[string]any{})
	surv := anlReqList(anlGet(anlGet(r, "mutants"), "survivors"))
	res := pciCoverageCommand(pckJSON(t, pckBounded), pckJSON(t, pckTraffic), map[string]any{})
	lines := res["lines"].([]any)
	for _, sv := range surv {
		want := "survives: " + anlJS(anlGet(sv, "description"))
		if k := anlGet(sv, "killer"); anlTruthy(k) {
			want += " (kill with " + anlJSON(k) + ")"
		}
		found := false
		for _, l := range lines {
			found = found || l == want
		}
		if !found {
			t.Errorf("no line %q in %v", want, lines)
		}
	}
}
