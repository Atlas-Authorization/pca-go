package pca

import (
	"math"
	"testing"
)

func TestL4cLatencyZeroParamsAreFinite(t *testing.T) {
	zero := 0.0
	b := RevocationLatencyBound(LatencyParams{MaxHeadAgeMs: 0, HeadIntervalMs: 0, MaxClockSkewMs: &zero, PinRefreshMs: &zero})
	if math.IsInf(b.PublishedMs, 0) || math.IsInf(b.UnpinnedMs, 0) || math.IsInf(b.PinnedMs, 0) {
		t.Fatalf("zero is a valid parameter: %+v", b)
	}
	neg := -1.0
	for _, p := range []LatencyParams{{MaxHeadAgeMs: -1}, {HeadIntervalMs: -1}, {MaxClockSkewMs: &neg}, {PinRefreshMs: &neg}} {
		if b := RevocationLatencyBound(p); !math.IsInf(b.PublishedMs, 1) || !math.IsInf(b.UnpinnedMs, 1) || !math.IsInf(b.PinnedMs, 1) || b.HonestProversViable {
			t.Errorf("%+v: %+v", p, b)
		}
	}
}

func l4cBudgetState(mod func(s, root map[string]any)) map[string]any {
	root := map[string]any{"domain": "d", "B": jsNumber(10)}
	s := map[string]any{"nodes": map[string]any{"r": root}, "root": "r", "kappa": jsNumber(1), "bMax": jsNumber(10)}
	if mod != nil {
		mod(s, root)
	}
	return s
}

func l4cAlloc(state any, alloc float64) map[string]any {
	return AllocateSub(state, map[string]any{"id": "c", "domain": "d", "parent": "r", "alloc": jsNumber(alloc)})
}

func TestL4cBudgetStateValidationRefusesEachMalformedPart(t *testing.T) {
	if r := l4cAlloc(l4cBudgetState(nil), 5); r["ok"] != true {
		t.Fatalf("baseline refused: %v", r)
	}
	mods := map[string]func(s, root map[string]any){
		"nodes not an object": func(s, _ map[string]any) { s["nodes"] = "x" },
		"root not a string":   func(s, _ map[string]any) { s["root"] = 5 },
		"kappa not a number":  func(s, _ map[string]any) { s["kappa"] = "x" },
		"bMax not a number":   func(s, _ map[string]any) { s["bMax"] = "x" },
		"kappa zero":          func(s, _ map[string]any) { s["kappa"] = jsNumber(0) },
		"kappa negative":      func(s, _ map[string]any) { s["kappa"] = jsNumber(-1) },
		"bMax negative":       func(s, _ map[string]any) { s["bMax"] = jsNumber(-1) },
		"root not in nodes":   func(s, _ map[string]any) { s["root"] = "zz" },
		"node domain":         func(_, n map[string]any) { n["domain"] = 1 },
		"node B not a number": func(_, n map[string]any) { n["B"] = "x" },
		"node B negative":     func(_, n map[string]any) { n["B"] = jsNumber(-1) },
		"node parent":         func(_, n map[string]any) { n["parent"] = 1 },
	}
	for name, mod := range mods {
		if r := l4cAlloc(l4cBudgetState(mod), 5); r["ok"] != false || r["reason"] != "malformed budget state" {
			t.Errorf("%s: %v", name, r)
		}
	}
	if r := AllocateSub("x", nil); r["reason"] != "malformed budget state" {
		t.Errorf("state not an object: %v", r)
	}
}

func TestL4cBudgetStateAcceptsZeroBudgets(t *testing.T) {
	s := l4cBudgetState(func(s, root map[string]any) { root["B"] = jsNumber(0); s["bMax"] = jsNumber(0) })
	if r := l4cAlloc(s, 0); r["ok"] != true {
		t.Fatalf("a zero budget is a valid budget: %v", r)
	}
}

func TestL4cAnchorCrossReferenceNeedsADomainKey(t *testing.T) {
	if _, err := AnchorCrossReference(nil, "c", jsNumber(1)); err == nil || err.Error() != "anchorCrossReference: a domain key is required" {
		t.Fatalf("got %v", err)
	}
}

func TestL4cBuildMeshExampleRefusesANonFiniteClock(t *testing.T) {
	ex, err := BuildMeshExample(math.NaN())
	if err == nil || ex != nil {
		t.Fatalf("a NaN clock must fail: %v %v", ex, err)
	}
}

func TestL4cForkDemoShowsTheForkRejected(t *testing.T) {
	d, err := DemonstrateForkRejection()
	if err != nil {
		t.Fatal(err)
	}
	if !d.HonestExtensionCosigned || !d.ForkLargerThanPrior || !d.SizeOnlyCheckWouldAccept || !d.ForkRejected || d.ForkReason == "" {
		t.Fatalf("%+v", d)
	}
}
