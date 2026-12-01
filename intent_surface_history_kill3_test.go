package pca

import "testing"

// An unreadable pre-state (the candidate time is not an integer) is a store-corruption error naming the accumulator.
func TestM5xAccContextForUnreadablePreState(t *testing.T) {
	root := map[string]any{"accumulators": []any{
		map[string]any{"id": "b", "holder": map[string]any{"kind": "site_local"}, "agg": "count", "win": map[string]any{"kind": "rolling", "ms": 1000.0}},
	}}
	res, err := AccContextFor(root, nil, map[string]any{}, 1.5, nil, false)
	want := "accContextFor: the pre-state of 'b' is unreadable (store corruption)"
	if err == nil || res != nil || err.Error() != want {
		t.Fatalf("got %v %v", res, err)
	}
}
