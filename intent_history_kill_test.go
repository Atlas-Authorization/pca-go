package pca

import "testing"

// A counted event stamped exactly at the candidate time under an accumulator without a window is the reference's throw.
func TestP6xAccPreStateNoWindowEventAtCandidateTime(t *testing.T) {
	a := map[string]any{"agg": "count"}
	ev := map[string]any{"status": "committed", "t": jnum(5), "verb": "v", "params": map[string]any{}}
	if pre, ok := accPreState(a, []any{ev}, map[string]any{}, jnum(5), nil, false); ok || pre != nil {
		t.Fatalf("%v %v", pre, ok)
	}
}

// A history entry that is not an object counts nothing and leaves the monitor state unchanged.
func TestP6xMonitorStateSkipsNonObjectEntry(t *testing.T) {
	m := map[string]any{"kind": "never", "p": map[string]any{}}
	if got := monitorState(m, []any{"junk"}); got != "clean" {
		t.Fatalf("%q", got)
	}
}
