package pca

import "testing"

// intentx_provenance.go ixProvenanceFriction: the floor never lowers a stronger base friction.
func TestIxProvenanceFrictionKeepsStrongerBase(t *testing.T) {
	cases := []struct{ base, sens, level, want any }{
		{"device", "material", "trusted", "device"},
		{"device", "critical", "web", "device"},
		{"typed", "material", "web", "typed"},
		{"tap", "material", "web", "hold"},
		{"hold", "critical", "agent", "typed"},
		{"bogus", "critical", "web", "typed"},
	}
	for _, c := range cases {
		if got := ixProvenanceFriction(c.base, c.sens, c.level); got != c.want {
			t.Fatalf("%v/%v/%v: got %v want %v", c.base, c.sens, c.level, got, c.want)
		}
	}
}

// intentx_provenance.go ixWithinGrantRegret: the best admitted option sets the regret, fractional regrets included.
func TestIxWithinGrantRegretValues(t *testing.T) {
	u := func(x any) float64 { return x.(float64) }
	all := func(any) bool { return true }
	r, adm := ixWithinGrantRegret(IntentRegretCase{Feasible: []any{1.0, 1.5, 2.0}, Chosen: 1.0, Admits: all, Utility: u})
	if !adm || r != 1 {
		t.Fatalf("regret %v admitted %v", r, adm)
	}
	r, adm = ixWithinGrantRegret(IntentRegretCase{Feasible: []any{1.0, 1.5}, Chosen: 1.0, Admits: all, Utility: u})
	if !adm || r != 0.5 {
		t.Fatalf("fractional regret %v admitted %v", r, adm)
	}
	r, _ = ixWithinGrantRegret(IntentRegretCase{Feasible: []any{1.0, 1.5}, Chosen: 1.5, Admits: all, Utility: u})
	if r != 0 {
		t.Fatalf("the best choice has no regret: %v", r)
	}
}
