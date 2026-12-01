package pca

import "testing"

func TestP1xLatticeViewUncertainNeedsMoreThanTheNoiseFloor(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	m := l.models[0]
	l.refresh(m)
	ceilings := ixMkMust(IntentCeilingAdmitters(map[string]any{}))
	m.p[0] = 1e-12
	view := ixMkMust(IntentLatticeView(l, ceilings))
	if n := len(ixL(view["uncertain"])); n != 0 {
		t.Fatalf("an acceptance of exactly 1e-12 is not uncertain: %v", view)
	}
	m.p[0] = l.tau / 2
	view = ixMkMust(IntentLatticeView(l, ceilings))
	if n := len(ixL(view["uncertain"])); n != 1 {
		t.Fatalf("a cell between the floor and tau is uncertain: %v", view)
	}
}

func TestP1xCeilingAdmittersRefuseAMalformedCeiling(t *testing.T) {
	c, err := IntentCeilingAdmitters(map[string]any{"org": nil})
	if err == nil || c != nil {
		t.Fatalf("a null ceiling must be refused: %v %v", c, err)
	}
}
