package pca

import "testing"

func TestGoalCpUpper95PanicsOnInvalidCounts(t *testing.T) {
	if goalCpUpper95(0, 0) != 1 {
		t.Fatal("n = 0 must give 1")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("k > n must panic")
		}
	}()
	goalCpUpper95(5, 3)
}

func TestGoalCalibrateZeroSlopeMinN(t *testing.T) {
	rows := []any{[]any{float64(0)}}
	r := goalCalibrate(rows, map[string]any{"a": float64(0), "b": float64(0)}, nil)
	m, ok := r["minN"].(map[string]any)
	if !ok || m["$num"] != "Infinity" {
		t.Fatalf("minN with a = 0 must stay Infinity: %v", r["minN"])
	}
}
