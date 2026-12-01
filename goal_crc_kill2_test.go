package pca

import (
	"strings"
	"testing"
)

func TestN7xGoalCalibrateNoRowsIsNoLevels(t *testing.T) {
	_, err := GoalCalibrate([]any{}, map[string]any{"a": float64(1), "b": float64(10)}, nil)
	if err == nil || !strings.Contains(err.Error(), "calibrate: no levels") {
		t.Fatalf("no calibration rows: %v", err)
	}
}
