package pca

import (
	"math/big"
	"testing"
)

func TestP6xRangeVerifyRefusesMalformedShapes(t *testing.T) {
	b := big.NewInt(9)
	c, err := CommitRisk(float64(5), b)
	if err != nil {
		t.Fatal(err)
	}
	fresh := func() map[string]any {
		p, err := ProveRiskRange(float64(5), b)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if !VerifyRiskRange(c.Commitment, fresh()) {
		t.Fatal("the baseline proof verifies")
	}
	cases := map[string]func(p map[string]any){
		"bc not a list":    func(p map[string]any) { p["bitCommitments"] = "x" },
		"or not a list":    func(p map[string]any) { p["or"] = "x" },
		"bc short":         func(p map[string]any) { p["bitCommitments"] = p["bitCommitments"].([]any)[:RatchetNBits-1] },
		"or short":         func(p map[string]any) { p["or"] = p["or"].([]any)[:RatchetNBits-1] },
		"bc long":          func(p map[string]any) { p["bitCommitments"] = append(p["bitCommitments"].([]any), "x") },
		"or long":          func(p map[string]any) { p["or"] = append(p["or"].([]any), "x") },
		"both not lists":   func(p map[string]any) { p["bitCommitments"] = nil; p["or"] = nil },
		"agg missing":      func(p map[string]any) { delete(p, "agg") },
		"n wrong":          func(p map[string]any) { p["n"] = float64(RatchetNBits - 1) },
		"n bool":           func(p map[string]any) { p["n"] = true },
	}
	for name, mut := range cases {
		p := fresh()
		mut(p)
		if VerifyRiskRange(c.Commitment, p) {
			t.Fatalf("%s must not verify", name)
		}
	}
}
