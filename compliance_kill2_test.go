package pca

import "testing"

func TestKill2BudgetAllocNeedsTheBudgetAllocType(t *testing.T) {
	for _, c := range []struct {
		cv   any
		want bool
	}{
		{map[string]any{"type": "budget_alloc", "limit": 5.0}, true},
		{map[string]any{"type": "budget_alloc", "limit": 0.0}, true},
		{map[string]any{"type": "budget_alloc", "limit": -1.0}, false},
		{map[string]any{"type": "other", "limit": 5.0}, false},
		{map[string]any{"limit": 5.0}, false},
		{"budget_alloc", false},
		{nil, false},
	} {
		if got := cmpIsBudgetAlloc(c.cv); got != c.want {
			t.Errorf("cmpIsBudgetAlloc(%v) = %v, want %v", c.cv, got, c.want)
		}
	}
}

// A falsy event is counted in the total but is no action: it is not allowed, denied or stepped up.
func TestKill2ComputeStatsSkipsFalsyEvents(t *testing.T) {
	s := cmpComputeStats([]any{nil, false, ""})
	if s.total != 3 || s.allowed != 0 || s.denied != 0 || s.stepUp != 0 || s.verifiable != 0 || s.human != 0 {
		t.Fatalf("stats: %+v", s)
	}
}
