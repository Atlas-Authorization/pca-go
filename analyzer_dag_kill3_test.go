package pca

import "testing"

func p2xDagStep(id string, kv ...any) map[string]any {
	s := map[string]any{"id": id, "deps": []any{}}
	for i := 0; i < len(kv); i += 2 {
		s[kv[i].(string)] = kv[i+1]
	}
	return s
}

func p2xDagPlan(steps []any, edges []any, caps map[string]any) map[string]any {
	return map[string]any{"steps": steps, "edges": edges, "budget": map[string]any{"caps": caps}}
}

func TestP2xDagExposureRefusesANonStringStepID(t *testing.T) {
	b := p2xDagPlan([]any{p2xDagStep("a", "id", 5.0)}, []any{}, map[string]any{})
	_, err := anlTry(func() any { return AnalyzerDagExposure(b) })
	if err == nil || err.Error() != "step id is not a string" {
		t.Fatalf("got %v", err)
	}
}

func TestP2xDagExposureCostOverCapBoundary(t *testing.T) {
	steps := []any{
		p2xDagStep("over", "cost", map[string]any{"uncapped": 1.0}),
		p2xDagStep("equal", "cost", map[string]any{"y": 5.0}),
	}
	out := AnalyzerDagExposure(p2xDagPlan(steps, []any{}, map[string]any{"y": 5.0}))
	never, _ := out["neverRunnable"].([]any)
	if len(never) != 1 {
		t.Fatalf("%v", never)
	}
	if m, _ := never[0].(map[string]any); m["step"] != "over" || m["reason"] != "cost_over_cap" {
		t.Fatalf("%v", never[0])
	}
}

func TestP2xDagExposureSinkProtection(t *testing.T) {
	lbl := []any{"x"}
	none := []any{}
	steps := []any{
		p2xDagStep("s1", "sink", "k", "deny_labels", lbl, "escalate_labels", none),
		p2xDagStep("s2", "sink", "k", "deny_labels", none, "escalate_labels", lbl),
		p2xDagStep("s3", "sink", "k", "deny_labels", none, "escalate_labels", none),
	}
	edges := []any{map[string]any{"from": map[string]any{"step": "s1"}, "to": map[string]any{"step": "s3"}, "deny_labels": lbl}}
	out := AnalyzerDagExposure(p2xDagPlan(steps, edges, map[string]any{}))
	sinks, _ := out["sinks"].([]any)
	if len(sinks) != 3 {
		t.Fatalf("%v", sinks)
	}
	for _, s := range sinks {
		m, _ := s.(map[string]any)
		if m["protected"] != true {
			t.Errorf("%v must be protected", m["step"])
		}
	}
	if u, _ := out["unprotectedSinks"].([]any); len(u) != 0 {
		t.Fatalf("%v", u)
	}
}

func TestP2xDagExposureLineageOfACycleTerminates(t *testing.T) {
	none := []any{}
	steps := []any{p2xDagStep("a", "sink", "k", "deny_labels", none, "escalate_labels", none), p2xDagStep("b")}
	edges := []any{
		map[string]any{"from": map[string]any{"step": "a"}, "to": map[string]any{"step": "b"}},
		map[string]any{"from": map[string]any{"step": "b"}, "to": map[string]any{"step": "a"}, "deny_labels": none},
	}
	out := AnalyzerDagExposure(p2xDagPlan(steps, edges, map[string]any{}))
	sinks, _ := out["sinks"].([]any)
	m, _ := sinks[0].(map[string]any)
	lin, _ := m["lineage"].([]any)
	if len(lin) != 2 || lin[0] != "a" || lin[1] != "b" {
		t.Fatalf("%v", lin)
	}
}

func TestP2xDagExposureLineageFromAnUnknownStep(t *testing.T) {
	none := []any{}
	steps := []any{p2xDagStep("a", "sink", "k", "deny_labels", none, "escalate_labels", none)}
	edges := []any{map[string]any{"from": map[string]any{"step": "zz"}, "to": map[string]any{"step": "a"}, "deny_labels": none}}
	_, err := anlTry(func() any { return AnalyzerDagExposure(p2xDagPlan(steps, edges, map[string]any{})) })
	if err == nil || err.Error() != "feeds.get is not a function or its return value is not iterable" {
		t.Fatalf("got %v", err)
	}
}
