//go:build !pcagoalkernel

package pca

import "testing"

// Without the kernel every wrapper reports ErrGoalKernelNotBuilt instead of swallowing the panic.
func TestN4xGoalTypecheckReportsKernelNotBuilt(t *testing.T) {
	r, err := GoalTypecheck(map[string]any{}, map[string]any{})
	if err != ErrGoalKernelNotBuilt || r != nil {
		t.Fatalf("got %v %v", r, err)
	}
}
