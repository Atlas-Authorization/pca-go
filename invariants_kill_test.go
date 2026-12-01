package pca

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func invKillSeed(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestInvSpecToCaveatBudgetBase(t *testing.T) {
	for name, start := range map[string]float64{"-inf": math.Inf(-1), "nan": math.NaN(), "+inf": math.Inf(1)} {
		running := start
		c, err := invSpecToCaveat(map[string]any{"k": "budget_frac", "frac": 0.5}, &running)
		if err != nil || running != 500000 {
			t.Fatalf("%s: running %v err %v", name, running, err)
		}
		if m := c.(map[string]any); m["type"] != "budget_alloc" || m["limit"] != jsNumber(500000) {
			t.Fatalf("%s: %v", name, c)
		}
	}
	running := 1000.0
	if _, err := invSpecToCaveat(map[string]any{"k": "budget_frac", "frac": 0.25}, &running); err != nil || running != 250 {
		t.Fatalf("a finite base is kept: %v %v", running, err)
	}
}

func TestInvSpecToCaveatRefusals(t *testing.T) {
	running := math.Inf(1)
	if c, err := invSpecToCaveat(map[string]any{"k": "budget_frac"}, &running); err == nil || c != nil || err.Error() != "invariants: budget_frac without a number" {
		t.Fatalf("a budget fraction needs a number: %v %v", c, err)
	}
	if c, err := invSpecToCaveat(map[string]any{"k": "zzz"}, &running); err == nil || c != nil || err.Error() != `unknown caveat spec "zzz"` {
		t.Fatalf("an unknown spec: %v %v", c, err)
	}
	if cs, err := invCaveats([]map[string]any{{"k": "rate", "max": 1.0}, {"k": "zzz"}}, &running); err == nil || cs != nil {
		t.Fatalf("a bad spec in the list fails the list: %v %v", cs, err)
	}
}

func TestInvariantBuildChainErrors(t *testing.T) {
	bad := []map[string]any{{"k": "expires", "at": math.NaN()}} // a spec that builds, but has no canonical form
	unknown := []map[string]any{{"k": "zzz"}}
	for name, m := range map[string]InvariantChainModel{
		"principal seed":   {PrincipalSeed: []byte{1}, Holder0Seed: invKillSeed(2)},
		"holder seed":      {PrincipalSeed: invKillSeed(1), Holder0Seed: []byte{2}},
		"root specs":       {PrincipalSeed: invKillSeed(1), Holder0Seed: invKillSeed(2), RootSpecs: unknown},
		"mint":             {PrincipalSeed: invKillSeed(1), Holder0Seed: invKillSeed(2), RootSpecs: bad},
		"hop seed":         {PrincipalSeed: invKillSeed(1), Holder0Seed: invKillSeed(2), Hops: []InvariantHop{{HolderSeed: []byte{3}}}},
		"hop specs":        {PrincipalSeed: invKillSeed(1), Holder0Seed: invKillSeed(2), Hops: []InvariantHop{{HolderSeed: invKillSeed(3), AddedSpecs: unknown}}},
		"delegate":         {PrincipalSeed: invKillSeed(1), Holder0Seed: invKillSeed(2), Hops: []InvariantHop{{HolderSeed: invKillSeed(3), AddedSpecs: bad}}},
	} {
		if c, err := InvariantBuildChain(m); err == nil || c != nil {
			t.Errorf("%s: must fail, got %v %v", name, c, err)
		}
	}
	c, err := InvariantBuildChain(InvariantChainModel{PrincipalSeed: invKillSeed(1), Holder0Seed: invKillSeed(2), Hops: []InvariantHop{{HolderSeed: invKillSeed(3)}}})
	if err != nil || len(c.Caps) != 2 || len(c.Holders) != 2 {
		t.Fatalf("a good model builds: %v %v", c, err)
	}
}

func TestInvClamp01NegativeZero(t *testing.T) {
	if got := invClamp01(math.Copysign(0, -1)); !math.Signbit(got) {
		t.Error("an in-range value is returned as it is, negative zero included")
	}
	for in, want := range map[float64]float64{-0.5: 0, 0.5: 0.5, 1: 1, 1.5: 1} {
		if got := invClamp01(in); got != want {
			t.Errorf("%v: got %v", in, got)
		}
	}
}

func TestInvariantWorsenRefusals(t *testing.T) {
	full := map[string]any{"semanticDistance": 0.1, "blastRadius": 0.1, "taint": 0.1, "age": 0.1, "reversibility": 0.5, "confidence": 0.5}
	d := map[string]any{"dSem": 0.1, "dBlast": 0.1, "dTaint": 0.1, "dAge": 0.1, "dRev": 0.25, "dConf": 0.1}
	out, err := InvariantWorsen(full, d)
	if err != nil || out["reversibility"] != jsNumber(0.25) {
		t.Fatalf("a good input: %v %v", out, err)
	}
	noBase := map[string]any{"blastRadius": 0.1, "taint": 0.1, "age": 0.1, "reversibility": 0.5, "confidence": 0.5}
	if out, err := InvariantWorsen(noBase, d); out != nil || err == nil || err.Error() != "invariants: semanticDistance is not a number" {
		t.Fatalf("a missing base axis: %v %v", out, err)
	}
	// the first problem is the one reported, a later one does not replace it
	noBoth := map[string]any{"dSem": 0.1}
	if _, err := InvariantWorsen(noBase, noBoth); err == nil || !strings.Contains(err.Error(), "semanticDistance") {
		t.Fatalf("the first error is kept: %v", err)
	}
}
