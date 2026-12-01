package pca

import (
	"testing"
)

// A grouped accumulator whose key the candidate lacks is left out, and the accumulators after it are still read.
func TestN6xAccContextForSkipsUngroupableAndContinues(t *testing.T) {
	site := map[string]any{"kind": "site_local"}
	root := map[string]any{"accumulators": []any{
		map[string]any{"id": "g", "holder": site, "key": "action.params.q", "agg": "count", "win": map[string]any{"kind": "rolling", "ms": 1000.0}},
		map[string]any{"id": "b", "holder": site, "agg": "count", "win": map[string]any{"kind": "rolling", "ms": 1000.0}},
	}}
	res, err := AccContextFor(root, nil, map[string]any{}, 1000.0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	state := res["state"].(map[string]any)
	if _, has := state["g"]; has {
		t.Fatalf("the grouped accumulator without its key must be left out: %v", state)
	}
	if _, has := state["b"]; !has {
		t.Fatalf("the later accumulator must still be read: %v", state)
	}
}

// A monitor declaration that is not an object is refused by name.
func TestN6xAccContextForMonitorNotObject(t *testing.T) {
	res, err := AccContextFor(map[string]any{"monitors": []any{"x"}}, nil, nil, 1.0, nil, false)
	if res != nil || err == nil || err.Error() != "accContextFor: a monitor declaration is not an object" {
		t.Fatalf("got %v %v", res, err)
	}
}

// An unreadable declaration aborts the admission before Verify runs.
func TestN6xAdmitIntentActionContextErrorAborts(t *testing.T) {
	called := false
	_, err := AdmitIntentAction(ishKillStore{}, IntentAdmission{
		Session: "s", Root: map[string]any{"monitors": []any{"x"}}, Event: map[string]any{"id": "e"},
		Verify: func(acc map[string]any) (bool, any, error) { called = true; return true, nil, nil },
	})
	if err == nil || called || err.Error() != "accContextFor: a monitor declaration is not an object" {
		t.Fatalf("err=%v called=%v", err, called)
	}
}
