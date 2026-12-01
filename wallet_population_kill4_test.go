package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestP3xWalletJSRoundHalfGoesUp(t *testing.T) {
	for _, c := range []struct{ in, want float64 }{{0.5, 1}, {2.5, 3}, {-2.5, -2}, {0.49, 0}, {1.5, 2}, {-0.4, 0}} {
		if got := walletJSRound(c.in); got != c.want {
			t.Fatalf("walletJSRound(%v) = %v want %v", c.in, got, c.want)
		}
	}
}

func TestP3xWalletPopulationCellKeyRefusesMissingCoordinates(t *testing.T) {
	vs := &WalletVerb{Verb: "v", Dims: []WalletDim{{Kind: "cat", Path: "x", Values: []WalletOmegaValue{{Kind: "exact", Value: "A"}}}}}
	key, err := WalletPopulationCellKey(strings.Repeat("A", 43), vs, nil)
	if err == nil || key != "" || err.Error() != "coordsOfBox: empty side" {
		t.Fatalf("got %q %v", key, err)
	}
	key, err = WalletPopulationCellKey(strings.Repeat("A", 43), vs, []int{0})
	if err != nil || key == "" {
		t.Fatalf("a real cell has a key: %q %v", key, err)
	}
}

func TestP3xWalletAggregatorMaxCellsBounds(t *testing.T) {
	digest := strings.Repeat("A", 43)
	if a, err := NewWalletPopulationAggregator(digest, "p", 1.0, nil); err != nil || a == nil {
		t.Fatalf("a cap of one cell is legal: %v", err)
	}
	if a, err := NewWalletPopulationAggregator(digest, "p", 0.0, nil); err == nil || a != nil ||
		err.Error() != "PopulationAggregator: maxCellsPerPrincipal must be a positive integer" {
		t.Fatalf("a cap of zero is refused: %v", err)
	}
}

func p3xVote(digest, principal, cell string) map[string]any {
	return map[string]any{"schemaDigest": digest, "period": "p", "y": 1.0, "principal": principal, "cellKey": cell}
}

func p3xZeroNoise() WalletRand { return func() (float64, error) { return 1, nil } }

func TestP3xWalletReleaseSuppressesOnlyTheSmallCells(t *testing.T) {
	digest := strings.Repeat("A", 43)
	a, err := NewWalletPopulationAggregator(digest, "p", nil, p3xZeroNoise())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []map[string]any{p3xVote(digest, "u1", "a"), p3xVote(digest, "u1", "b"), p3xVote(digest, "u2", "b")} {
		if r := a.Contribute(v); r["ok"] != true {
			t.Fatalf("vote refused: %v", r)
		}
	}
	two := 2.0
	rel, err := a.Release(WalletReleaseOptions{Epsilon: 0.5, Delta: 1e-5, MinCount: &two})
	if err != nil {
		t.Fatal(err)
	}
	cells := rel["cells"].(map[string]any)
	if _, has := cells["a"]; has || len(cells) != 1 {
		t.Fatalf("the one-vote cell is suppressed and the two-vote cell kept: %v", cells)
	}
	b := cells["b"].(map[string]any)
	if q := b["q"].(float64); math.Abs(q-0.98) > 1e-12 {
		t.Fatalf("q %v", q)
	}
}

func TestP3xWalletReleaseRefusals(t *testing.T) {
	digest := strings.Repeat("A", 43)
	boom := errors.New("boom")
	calls := 0
	a, err := NewWalletPopulationAggregator(digest, "p", nil, func() (float64, error) {
		calls++
		if calls == 3 {
			return 0.5, boom
		}
		return 0.5, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	a.Contribute(p3xVote(digest, "u1", "a"))
	rel, err := a.Release(WalletReleaseOptions{Epsilon: 0.5, Delta: 1e-5})
	if err != boom || rel != nil {
		t.Fatalf("the second noise draw fails: %v %v", rel, err)
	}
	zero := 0.0
	rel, err = a.Release(WalletReleaseOptions{Epsilon: 0.5, Delta: 1e-5, QMin: &zero})
	if err == nil || rel != nil || err.Error() != "release: qMin must be in (0, 0.5)" {
		t.Fatalf("qMin 0: %v %v", rel, err)
	}
}

func TestP3xWalletRandomizedResponse(t *testing.T) {
	for _, eps := range []float64{0.5, 1} {
		p, err := WalletRRKeepProbability(eps)
		if err != nil || !(p > 0.5 && p < 1) {
			t.Fatalf("keep probability of %v: %v %v", eps, p, err)
		}
	}
	got, err := WalletRandomizedResponse(1, 0, func() (float64, error) { return 0.5, nil })
	if err == nil || got != 0 {
		t.Fatalf("an invalid epsilon is refused: %v %v", got, err)
	}
	keep, _ := WalletRRKeepProbability(1)
	if got, err := WalletRandomizedResponse(1, 1, func() (float64, error) { return keep, nil }); err != nil || got != 0 {
		t.Fatalf("a draw equal to the keep probability flips: %v %v", got, err)
	}
	if got, err := WalletRandomizedResponse(1, 1, func() (float64, error) { return keep / 2, nil }); err != nil || got != 1 {
		t.Fatalf("a draw below the keep probability keeps: %v %v", got, err)
	}
}
