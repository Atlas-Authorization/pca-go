package pca

import (
	"strings"
	"testing"
)

func TestM6xRegionOfObservationUnknownVerbIsAnError(t *testing.T) {
	r, err := IntentRegionOfObservation(ixRfKillOmega(ixRfKillNum(5)), map[string]any{"verb": "zz"})
	if err == nil || r != nil || !strings.Contains(err.Error(), "regionOfObservation: no verb zz") {
		t.Fatalf("got %v %v", r, err)
	}
}

// A sub-cell counts only when it lies wholly inside the region: [5,10] is not inside [0,5].
func TestM6xSubCellsNeedBothBoundsInsideTheRegion(t *testing.T) {
	d := map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{5.0}}
	region := map[string]any{"dims": map[string]any{"x": map[string]any{"kind": "num", "lo": 0.0, "hi": 5.0}}}
	got := ixRfSubCells(d, region)
	if len(got) != 2 || got[0] != 0 || got[1] != 1 {
		t.Fatalf("cells of 0..4, 5..5, 6..10 inside 0..5: %v", got)
	}
	region = map[string]any{"dims": map[string]any{"x": map[string]any{"kind": "num", "lo": 0.0, "hi": 4.0}}}
	if got := ixRfSubCells(d, region); len(got) != 1 || got[0] != 0 {
		t.Fatalf("only the first cell is inside 0..4: %v", got)
	}
}

// With no part labelled yes for a new dimension, a positive observation is rescoped to a region beyond the dimension's top,
// which holds no cell: it is dropped, not moved onto a cell below the top.
func TestM6xAnswerPartialNoYesPartDropsPositiveObservations(t *testing.T) {
	omega := ixRfKillOmega(map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{5.0}})
	l := ixRfMk(omega, map[string]any{}, []any{map[string]any{"verb": "v", "values": map[string]any{"x": 2.0}, "y": 1.0, "source": "elicitation"}})
	if len(l.observations) != 1 {
		t.Fatalf("precondition: one observation, got %d", len(l.observations))
	}
	q := map[string]any{"verb": "v", "cell": []any{0.0}, "outcome": map[string]any{"verb": "v", "values": map[string]any{"x": 2.0}}}
	a := map[string]any{"path": "z", "newDim": map[string]any{"path": "z", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{9.0}}, "parts": []any{}}
	nxt, added, err := IntentAnswerPartial(l, q, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 0 || len(nxt.observations) != 0 {
		t.Fatalf("added %v, kept %d observations", added, len(nxt.observations))
	}
}
