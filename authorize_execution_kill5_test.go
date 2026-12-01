package pca

import "testing"

// The caller's own risk function is the one the pipeline consults, with the operation's params.
func TestP8xAuthorizeExecutionUsesTheCallerRisk(t *testing.T) {
	p, _, op, opts := l14Exec(t, nil)
	calls := 0
	var seen map[string]any
	inner := opts.Risk
	opts.Risk = func(g, params, pc map[string]any) map[string]any {
		calls++
		seen = params
		return inner(g, params, pc)
	}
	if d := AuthorizeExecution(p, op, opts); !d.Allow {
		t.Fatalf("%+v", d)
	}
	if calls == 0 {
		t.Fatal("the caller's risk function was never consulted")
	}
	if len(seen) != len(op.Params) {
		t.Fatalf("params passed to the risk function: %v", seen)
	}
}
