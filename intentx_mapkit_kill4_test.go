package pca

import (
	"strings"
	"testing"
)

func TestP7xMkCommitMapNeedsA32ByteSecret(t *testing.T) {
	cm, err := IntentCommitMap(ixMk2Headers("v"), ixMk2Cells("v"), ixMk2Metrics(), ixMk2Digest(), make([]byte, 31))
	if err == nil || cm != nil || err.Error() != "commit_map: the secret is 32 bytes" {
		t.Fatalf("got %v %v", cm, err)
	}
}

func p7xMkNumMap(t *testing.T) *IntentMapCommit {
	t.Helper()
	dim := map[string]any{"kind": "num", "path": "action.params.total", "lo": 0.0, "hi": 10.0, "cuts": []any{}}
	headers := []any{map[string]any{"verb": "v", "dims": []any{dim}}}
	cells := map[string][]any{"v": {map[string]any{"cell": []any{0.0}, "p_ppm": 0.0, "in_grant": false}}}
	cm, err := IntentCommitMap(headers, cells, ixMk2Metrics(), ixMk2Digest(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return cm
}

func TestP7xMkDiscloseRefusals(t *testing.T) {
	cm := p7xMkNumMap(t)
	if d, err := cm.Disclose("v", nil, map[string]any{"total": 5.0}); err != nil || d == nil {
		t.Fatalf("an action inside the map opens: %v %v", d, err)
	}
	d, err := cm.Disclose("nope", nil, map[string]any{"total": 5.0})
	if err == nil || d != nil || err.Error() != "commit_map.disclose: verb nope is not in the map" {
		t.Errorf("unknown verb: %v %v", d, err)
	}
	d, err = cm.Disclose("v", nil, map[string]any{"total": "x"})
	if err == nil || d != nil || !strings.HasPrefix(err.Error(), "commit_map.disclose: ") {
		t.Errorf("a parameter outside every cell: %v %v", d, err)
	}
}

func TestP7xMkVerifyMapNeedsItsCells(t *testing.T) {
	m, err := IntentEmitMap(ixMk2Observed(t), "ref")
	if err != nil {
		t.Fatal(err)
	}
	delete(m, "cells")
	found := false
	for _, p := range ixL(IntentVerifyMap(m)["problems"]) {
		if ixS(p) == "replay failed: KeyError: cells" {
			found = true
		}
	}
	if !found {
		t.Errorf("no replay failure for a missing member: %v", IntentVerifyMap(m)["problems"])
	}
}

func TestP7xMkCommitIntentMapNeedsEveryCell(t *testing.T) {
	dim := map[string]any{"kind": "cat", "path": "action.params.a", "values": []any{
		map[string]any{"kind": "exact", "value": "x"}, map[string]any{"kind": "exact", "value": "y"}}}
	m := map[string]any{
		"omega":   map[string]any{"verbs": []any{map[string]any{"verb": "v", "dims": []any{dim}}}},
		"cells":   []any{map[string]any{"verb": "v", "cell": []any{0.0}, "p_ppm": 0.0, "in_grant": false}},
		"metrics": map[string]any{}, "learner": map[string]any{}}
	cm, err := IntentCommitIntentMap(m, make([]byte, 32))
	if err == nil || cm != nil || err.Error() != "commitIntentMap: the map does not list every cell of v" {
		t.Fatalf("got %v %v", cm, err)
	}
}
