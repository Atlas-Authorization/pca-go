//go:build !pcagoalkernel

package pca

import "testing"

func m6xGoalStubPanics(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		r := recover()
		if err, ok := r.(error); !ok || err != ErrGoalKernelNotBuilt {
			t.Errorf("%s: want a panic with ErrGoalKernelNotBuilt, got %v", name, r)
		}
	}()
	f()
}

// Without the kernel build tag every kernel-backed call refuses by panicking, never by returning an empty result.
func TestM6xGoalKernelStubsPanic(t *testing.T) {
	m6xGoalStubPanics(t, "unavailable", func() { goalKernelUnavailable() })
	m6xGoalStubPanics(t, "typecheck", func() { goalTypecheck(nil, nil) })
	m6xGoalStubPanics(t, "compile", func() { goalCompileGoal(nil, nil) })
	m6xGoalStubPanics(t, "decide goal", func() { goalDecideGoal(nil, nil, nil, nil) })
	m6xGoalStubPanics(t, "decide policy", func() { goalDecidePolicy(nil, nil, nil, nil) })
	m6xGoalStubPanics(t, "render tape", func() { goalRenderTape(nil) })
}
