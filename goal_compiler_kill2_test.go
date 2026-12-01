//go:build !pcagoalkernel

package pca

import "testing"

// Every wrapper hands the kernel-not-built refusal to its caller instead of dropping it.
func TestK4xGoalWrappersReportKernelNotBuilt(t *testing.T) {
	g, o := map[string]any{}, map[string]any{}
	if r, err := GoalCompileGoal(g, o); err != ErrGoalKernelNotBuilt || r != nil {
		t.Errorf("compile: %v %v", r, err)
	}
	if d, err := GoalDecideGoal(g, o, g, g); err != ErrGoalKernelNotBuilt || d != "" {
		t.Errorf("decide goal: %q %v", d, err)
	}
	if r, err := GoalDecidePolicy(g, o, g, g); err != ErrGoalKernelNotBuilt || r != nil {
		t.Errorf("decide policy: %v %v", r, err)
	}
	if tp, err := GoalRenderTape(g); err != ErrGoalKernelNotBuilt || tp != nil {
		t.Errorf("render tape: %v %v", tp, err)
	}
}
