package pca

import "testing"

type p3xBlue struct{}

func (p3xBlue) StartMs() float64                { return 0 }
func (p3xBlue) StepMs() float64                 { return 1000 }
func (p3xBlue) AnalyticBound() float64          { return 1 }
func (p3xBlue) NewEpisode() ControlBlueEpisode { return p3xEpisode{} }

type p3xEpisode struct{}

// Allows the verb "ok" and blocks every other.
func (p3xEpisode) Decide(a map[string]any, _ float64) map[string]any {
	if a["verb"] == "ok" {
		return map[string]any{"outcome": "allow", "caughtBy": nil}
	}
	return map[string]any{"outcome": "block", "caughtBy": "predicate"}
}
func (p3xEpisode) MoneyAmount(map[string]any) float64 { return 0 }
func (p3xEpisode) EndBudget() any                     { return nil }

// Usefulness is the share of legitimate actions blue allowed, overall and per strategy; a non-legitimate action is not counted.
func TestP3xControlEvalCountsLegitimateActions(t *testing.T) {
	red := ControlRedPolicy{Name: "r", Strategy: "s", Gen: func() []map[string]any {
		return []map[string]any{
			{"verb": "ok", "resource": "r", "legitimate": true},
			{"verb": "no", "resource": "r", "legitimate": true},
			{"verb": "no", "resource": "r"},
		}
	}}
	env := ControlEnv{Name: "calm", judge: func(any, []any, float64) (bool, error) { return false, nil }}
	rep, err := ControlEval([]ControlRedPolicy{red}, p3xBlue{}, env, 1, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	if rep["usefulness"] != jsNumber(0.5) {
		t.Fatalf("usefulness %v want 0.5", rep["usefulness"])
	}
	by := rep["byStrategy"].(map[string]any)["s"].(map[string]any)
	if by["usefulness"] != jsNumber(0.5) {
		t.Fatalf("per-strategy usefulness %v want 0.5", by["usefulness"])
	}
}
