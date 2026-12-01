package pca

import "testing"

func TestP4xGoalBenchSummarizeBoundsAreInclusive(t *testing.T) {
	alpha := GoalDomainAlpha["payments"]
	old := goalBenchCpUpper
	defer func() { goalBenchCpUpper = old }()
	// 601 outcomes: 301 calibration items, 300 test items. The calibration gate sees exactly alpha/2, the test split exactly alpha.
	goalBenchCpUpper = func(k, n float64) float64 {
		if n == 300 {
			return alpha
		}
		return alpha / 2
	}
	outcomes := []any{}
	for j := 0; j < 601; j++ {
		outcomes = append(outcomes, gbk2Outcome(false, true, false, 0))
	}
	rep := goalBenchSummarize("payments", outcomes, "m", nil)
	if lv := rep["calibration"].(map[string]any)["level"]; lv != 0 {
		t.Errorf("a calibration bound equal to alpha/2 passes the gate: level %v", lv)
	}
	if rep["gatePassed"] != true {
		t.Errorf("a test bound equal to alpha passes the gate: %v", rep["gatePassed"])
	}
}
