package pca

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestP2xGoalCrcNumMarksOnlyPositiveInfinity(t *testing.T) {
	if m, ok := goalCrcNum(math.Inf(1)).(map[string]any); !ok || m["$num"] != "Infinity" {
		t.Fatalf("+Inf: %v", goalCrcNum(math.Inf(1)))
	}
	if v := goalCrcNum(math.Inf(-1)); v != any(json.Number("-Infinity")) {
		t.Fatalf("-Inf is a plain number: %v", v)
	}
}

func TestP2xGoalCalibrateAlphaNeedsBothNumbers(t *testing.T) {
	rows := []any{[]any{float64(0)}}
	for name, alpha := range map[string]any{
		"b missing": map[string]any{"a": float64(1)},
		"a missing": map[string]any{"b": float64(1)},
		"b text":    map[string]any{"a": float64(1), "b": "x"},
	} {
		if _, err := GoalCalibrate(rows, alpha, nil); err == nil || err.Error() != "alpha must be {a, b} numbers" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestP2xGoalCalibrateMinNAndBoundary(t *testing.T) {
	rows := []any{[]any{float64(0)}, []any{float64(0)}, []any{float64(0)}}
	r, err := GoalCalibrate(rows, map[string]any{"a": float64(1), "b": float64(4)}, nil)
	if err != nil || r == nil {
		t.Fatalf("%v %v", r, err)
	}
	// (k+1)*b == a*(n+1): 1*4 == 1*4, exactly feasible
	if r["feasible"] != true || r["level"] != 0 || r["correctedRisk"] != any(jsNumber(0.25)) {
		t.Fatalf("boundary: %v", r)
	}
	// minN = ceil(b/a) - 1 = 3
	if r["minN"] != any(jsNumber(3)) {
		t.Fatalf("minN: %v", r["minN"])
	}
}

func TestP2xGoalAssertMonotoneRefusals(t *testing.T) {
	if err := GoalAssertMonotone([]any{[]any{float64(0), float64(1)}}); err == nil || !strings.Contains(err.Error(), "not nonincreasing") {
		t.Errorf("increasing: %v", err)
	}
	if err := GoalAssertMonotone([]any{[]any{float64(2)}}); err == nil || !strings.Contains(err.Error(), "loss must be 0 or 1") {
		t.Errorf("non-binary: %v", err)
	}
	if err := GoalAssertMonotone([]any{[]any{float64(1), float64(0)}}); err != nil {
		t.Errorf("nonincreasing: %v", err)
	}
}

func TestP2xGoalCpUpper95(t *testing.T) {
	for name, c := range map[string][2]int64{"k negative": {-1, 5}, "n negative": {0, -1}, "k over n": {6, 5}} {
		if u, err := GoalCpUpper95(c[0], c[1]); err == nil || err.Error() != "cpUpper95: need integers 0 <= k <= n" || u != 0 {
			t.Errorf("%s: %v %v", name, u, err)
		}
	}
	if u, err := GoalCpUpper95(0, 0); err != nil || u != 1 {
		t.Errorf("(0,0): %v %v", u, err)
	}
	if u, err := GoalCpUpper95(5, 5); err != nil || u < 0.5 {
		t.Errorf("(5,5): %v %v", u, err)
	}
	if u, err := GoalCpUpper95(1, 10); err != nil || u < 0.39 || u > 0.40 {
		t.Errorf("(1,10): %v %v", u, err)
	}
}

func TestP2xGoalReportRefusesNonNumericRate(t *testing.T) {
	rep := map[string]any{
		"domain": "d", "alpha": float64(1), "gatePassed": true,
		"test": map[string]any{
			"n": float64(1), "widening": map[string]any{"k": float64(0), "rate": "x", "cpUpper95": float64(0.1)},
			"escalationRate": float64(0.1), "falseRestrictionRate": float64(0.1), "meanQuestions": float64(1),
		},
	}
	_, err := GoalRenderReportMarkdown([]any{rep}, map[string]any{"source": "live", "modelSet": "m"})
	if err == nil || err.Error() != "toFixed of a non-number" {
		t.Fatalf("%v", err)
	}
}
