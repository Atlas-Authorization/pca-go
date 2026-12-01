package pca

import (
	"math"
	"testing"
)

// A value within a thousandth of a microunit of a grid point snaps to it, the boundary included.
func TestP8xRtQuantizeUpSnapsAtTheToleranceEdge(t *testing.T) {
	x := 1e-9
	found := false
	for i := 0; i < 400 && !found; i++ {
		if i < 200 {
			x = math.Nextafter(x, 1)
		} else if i == 200 {
			x = math.Nextafter(1e-9, 0)
		} else {
			x = math.Nextafter(x, 0)
		}
		s := x * ixRtMicros
		found = s == 1e-3
	}
	if !found {
		t.Fatal("precondition: no value scales to exactly 0.001")
	}
	if got := ixRtQuantizeUp(x); got != 0 {
		t.Fatalf("x*1e6 is exactly 0.001 away from the grid point 0: got %v", got)
	}
}

// A value that is exactly a grid point stays itself even where scaling it back is off by more than the tolerance.
func TestP8xRtQuantizeUpKeepsAnExactLargeGridValue(t *testing.T) {
	found := false
	var x float64
	for r := int64(500000000000000); r < 500000000200000 && !found; r++ {
		fr := float64(r)
		cand := fr / ixRtMicros
		s := cand * ixRtMicros
		if s > fr && s-fr > 1e-3 && s-fr < 0.4 {
			x, found = cand, true
		}
	}
	if !found {
		t.Fatal("precondition: no grid value scales back above itself")
	}
	if got := ixRtQuantizeUp(x); got != x {
		t.Fatalf("got %v want %v", got, x)
	}
}

// A zero floor leaves the curve alone, a non-finite exposure is no exposure, and a fractional exposure still counts.
func TestP8xRtBondExposureHandling(t *testing.T) {
	policy := map[string]any{"floor": 0.0, "k": 1.0}
	if got := ixRtBond(policy, 0.5); got != 0.5 {
		t.Fatalf("fractional exposure: %v", got)
	}
	if got := ixRtBond(policy, 1); got != 1 {
		t.Fatalf("unit exposure: %v", got)
	}
	if got := ixRtBond(ixRtDefaultBond, math.Inf(1)); got != 1 {
		t.Fatalf("infinite exposure must give the floor: %v", got)
	}
	if got := ixRtBond(ixRtDefaultBond, math.NaN()); got != 1 {
		t.Fatalf("NaN exposure must give the floor: %v", got)
	}
}

func p8xRouteWorld(t *testing.T, p float64) (*IntentLearner, map[string]any) {
	t.Helper()
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "a", "reversibility": "reversible", "dims": []any{}}}}
	l := ixNewLearner(omega, nil, nil)
	o := map[string]any{"verb": "a", "values": map[string]any{}}
	l.Acceptance(o) // refresh the posterior so the pinned value below is kept
	l.model("a").p[0] = p
	return l, o
}

// The risk is scaled by hMax when it is positive.
func TestP8xRouteRiskScalesByAPositiveHMax(t *testing.T) {
	l, o := p8xRouteWorld(t, 0.5)
	r, err := IntentRouteAction(l, o, map[string]any{"hMax": 0.5})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := r["p"].(float64)
	harm, _ := r["harm"].(float64)
	if p >= 1 || harm <= 0 {
		t.Fatalf("precondition: p=%v harm=%v", p, harm)
	}
	want := math.Min(1, (1-p)*harm/0.5)
	other := math.Min(1, (1-p)*harm)
	if want == other {
		t.Fatalf("precondition: the two scalings must differ (%v)", want)
	}
	if got, _ := r["risk"].(float64); math.Abs(got-want) > 1e-12 {
		t.Fatalf("risk %v want %v", got, want)
	}
}

// Exactly at the unconfirmed boundary a risk-driven escalation is explained by the risk, not by the region.
func TestP8xRouteReasonAtTheBoundaryNamesTheRisk(t *testing.T) {
	l, o := p8xRouteWorld(t, 1-1e-12)
	r, err := IntentRouteAction(l, o, map[string]any{"hMax": 1000.0, "theta2": 0.0})
	if err != nil {
		t.Fatal(err)
	}
	if r["route"] != "optimistic" || r["reason"] != "risk ≥ θ₂: bonded claim + judges" {
		t.Fatalf("got %v %v", r["route"], r["reason"])
	}
}
