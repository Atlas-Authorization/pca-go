package pca

import "testing"

func TestN2xCheckFrameViolatedDeltaSkipsWhereReads(t *testing.T) {
	spec := map[string]any{"state": []any{"n"}, "writes": map[string]any{"v": []any{"n"}},
		"post": []any{map[string]any{"id": "p1", "verb": "v",
			"deltas": []any{map[string]any{"path": "n", "by": float64(1)}},
			"where":  []any{map[string]any{"field": "env.effect.q", "op": "eq", "value": float64(1)}}}}}
	action := map[string]any{"verb": "v", "resource": "r"}
	pre := map[string]any{"n": map[string]any{"digest": "d1", "value": float64(0)}}
	post := map[string]any{"n": map[string]any{"digest": "d2", "value": float64(5)}}
	r := ixCheckFrame(spec, action, pre, post, map[string]any{})
	if r["status"] != "violated" {
		t.Fatalf("%v", r)
	}
	pv, _ := r["postViolated"].([]any)
	if len(pv) != 1 || pv[0] != "p1" {
		t.Fatalf("postViolated: %v", r["postViolated"])
	}
	if m, _ := r["missing"].([]any); len(m) != 0 {
		t.Fatalf("a violated delta stops the postcondition: missing %v", m)
	}
}
