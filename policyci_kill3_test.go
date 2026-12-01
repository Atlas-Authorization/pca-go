package pca

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
)

func pck3PolicyDoc(field string, max int, rate bool) string {
	caveats := "[]"
	if rate {
		caveats = `[{"type":"rate","max":2,"per_secs":60}]`
	}
	return fmt.Sprintf(`{"predicates":[{"verb":"pay","resource":"*","where":[{"field":"action.params.%s","op":"lte","value":%d}]}],"caveats":%s}`, field, max, caveats)
}

func pck3Only(rules map[string]any) map[string]any {
	out := map[string]any{"overBroadGrant": false, "redundantCaveat": false, "privilegeEscalation": false, "dangerousReachability": false, "missingSafetyFloor": false}
	for k, v := range rules {
		out[k] = v
	}
	return out
}

func TestPolicyCiKill3ReachabilityUndecidableReasonIsReported(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "y", "resource": "*"}}, "caveats": []any{}}
	opts := map[string]any{"maxCombinations": float64(0), "rules": pck3Only(map[string]any{"dangerousReachability": map[string]any{
		"dangerousVerbs": []any{"zzz"}, "targets": []any{map[string]any{"verb": "x", "resource": "r"}}}})}
	fs, err := PolicyCiLintPolicy(policy, opts)
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v %v", fs, err)
	}
	f := fs[0].(map[string]any)
	want := "could not decide reachability of dangerous verb 'x' (undecidable: representative grid exceeded the bound; could not prove unreachable)"
	if f["rule"] != "dangerous-reachability" || f["severity"] != "warn" || f["message"] != want {
		t.Fatalf("%v", f)
	}
}

func TestPolicyCiKill3SafetyFloorPredicateWithoutResourceIsNonTrivial(t *testing.T) {
	policy := pckJSON(t, `{"predicates":[{"verb":"read","where":[{"field":"action.params.a","op":"eq","value":"x"}]}],"caveats":[{"type":"expires","at":"2099-01-01T00:00:00Z"}]}`)
	fs, err := PolicyCiLintPolicy(policy, map[string]any{"rules": pck3Only(map[string]any{"missingSafetyFloor": true})})
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v %v", fs, err)
	}
	f := fs[0].(map[string]any)
	if f["rule"] != "missing-safety-floor" || f["severity"] != "warn" ||
		f["message"] != "non-trivial grant has no blast-radius / rate / budget gate (max_blast_radius/rate/budget_alloc)" {
		t.Fatalf("%v", f)
	}
}

func TestPolicyCiKill3HexLiteralsUseTheExactSixtyFourBitPath(t *testing.T) {
	u := uint64(0x1000000000000081) // digit-by-digit accumulation rounds this twice and lands 256 below the exact value
	if got, ok := pciFlagNumber(map[string]any{"k": "0x1000000000000081"}, "k"); !ok || got != float64(u) {
		t.Fatalf("got %v %v, want %v", got, ok, float64(u))
	}
	if got, ok := pciFlagNumber(map[string]any{"k": "0xf"}, "k"); !ok || got != 15 {
		t.Fatalf("0xf: %v %v", got, ok)
	}
	if got, ok := pciFlagNumber(map[string]any{"k": "0x10000000000000000"}, "k"); !ok || got != math.Pow(2, 64) {
		t.Fatalf("2^64: %v %v", got, ok)
	}
	if _, err := strconv.ParseUint("1000000000000081", 16, 64); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyCiKill3DiffIntegerFlag(t *testing.T) {
	dir := pckSetup(t, map[string]string{
		"old.json": `{"predicates":[{"verb":"pay","resource":"*","where":[{"field":"action.params.amount","op":"lt","value":100}]}],"caveats":[]}`,
		"new.json": pck3PolicyDoc("amount", 100, false),
	})
	_, out := pckRun(t, dir, "diff", "old.json", "new.json", "--verb", "pay", "--integer")
	if !pckHas(out, "max exposure of pay rises by 1") {
		t.Errorf("integer: %q", out)
	}
	_, out = pckRun(t, dir, "diff", "old.json", "new.json", "--verb", "pay")
	if pckHas(out, "max exposure of pay rises") {
		t.Errorf("not integer: %q", out)
	}
}

func TestPolicyCiKill3DiffAmountFieldFlag(t *testing.T) {
	dir := pckSetup(t, map[string]string{
		"old.json":  pck3PolicyDoc("amount", 10, false),
		"new.json":  pck3PolicyDoc("amount", 20, false),
		"oldt.json": pck3PolicyDoc("total", 10, false),
		"newt.json": pck3PolicyDoc("total", 20, false),
	})
	_, out := pckRun(t, dir, "diff", "old.json", "new.json", "--verb", "pay")
	if !pckHas(out, "max exposure of pay rises by 10") {
		t.Errorf("default field: %q", out)
	}
	_, out = pckRun(t, dir, "diff", "oldt.json", "newt.json", "--verb", "pay", "--amount-field", "total")
	if !pckHas(out, "max exposure of pay rises by 10") {
		t.Errorf("given field: %q", out)
	}
	_, out = pckRun(t, dir, "diff", "oldt.json", "newt.json", "--verb", "pay")
	if pckHas(out, "max exposure of pay rises") {
		t.Errorf("the default field must not see the total field: %q", out)
	}
}

func TestPolicyCiKill3DiffEmptyAmountFieldFallsBackToDefault(t *testing.T) {
	r, err := PolicyCiDiffCommand(pckJSON(t, pck3PolicyDoc("amount", 10, false)), pckJSON(t, pck3PolicyDoc("amount", 20, false)),
		map[string]any{"verb": "pay", "amountField": ""})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range r["lines"].([]any) {
		found = found || l == "max exposure of pay rises by 10"
	}
	if !found {
		t.Errorf("%v", r["lines"])
	}
}

func TestPolicyCiKill3DiffWindowSecs(t *testing.T) {
	dir := pckSetup(t, map[string]string{
		"old.json":    pck3PolicyDoc("amount", 10, true),
		"new.json":    pck3PolicyDoc("amount", 20, true),
		"norate.json": pck3PolicyDoc("amount", 10, false),
	})
	// a 120 s window holds 2 * ceil(120/60) = 4 actions: 40 -> 80
	_, out := pckRun(t, dir, "diff", "old.json", "new.json", "--verb", "pay", "--window-secs", "120")
	if !pckHas(out, "max exposure of pay rises by 40") {
		t.Errorf("window: %q", out)
	}
	// without --window-secs the window is unbounded on both sides, so only the per-action peak moves
	_, out = pckRun(t, dir, "diff", "old.json", "new.json", "--verb", "pay")
	if !pckHas(out, "max exposure of pay rises by 10") {
		t.Errorf("no window: %q", out)
	}
	// dropping the rate caveat changes nothing without a window: no window value may be invented
	_, out = pckRun(t, dir, "diff", "old.json", "norate.json", "--verb", "pay")
	if pckHas(out, "max exposure") {
		t.Errorf("an absent --window-secs must not set a window: %q", out)
	}
}

func TestPolicyCiKill3GateFaultIsAnErrorNotAnExit(t *testing.T) {
	dir := pckSetup(t, map[string]string{"p.json": pckReadAll, "t.json": `{"kind":"pca-policy-tests","cases":[null]}`})
	code, err := pciRun([]string{"test", "p.json", "t.json"}, func(string) {}, dir)
	if err == nil || code != 0 {
		t.Fatalf("%d %v", code, err)
	}
}

// a policy over so many fields that the equivalence grid overflows: its surviving mutants have no counterexample to print
func TestPolicyCiKill3CoverageSurvivorWithoutKillerHasNoSuffix(t *testing.T) {
	conds := []string{}
	for i := 0; i < 14; i++ {
		conds = append(conds, fmt.Sprintf(`{"field":"action.params.f%d","op":"gt","value":5}`, i))
	}
	doc := pckJSON(t, `{"predicates":[{"verb":"x","resource":"*","where":[`+strings.Join(conds, ",")+`]}],"caveats":[]}`)
	traffic := pckJSON(t, `[{"verb":"x","resource":"r","params":{}}]`)
	p := PolicyCiToAnalyzerPolicy(doc)["policy"]
	r := anlCoverage(p, traffic, map[string]any{})
	res := pciCoverageCommand(doc, traffic, map[string]any{})
	lines := res["lines"].([]any)
	plain := 0
	for _, sv := range anlReqList(anlGet(anlGet(r, "mutants"), "survivors")) {
		if anlTruthy(anlGet(sv, "killer")) {
			continue
		}
		plain++
		want := "survives: " + anlJS(anlGet(sv, "description"))
		found := false
		for _, l := range lines {
			found = found || l == want
		}
		if !found {
			t.Errorf("no line %q", want)
		}
	}
	if plain == 0 {
		t.Fatal("setup: expected surviving mutants without a killer")
	}
}
