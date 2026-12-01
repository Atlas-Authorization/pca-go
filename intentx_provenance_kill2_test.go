package pca

import "testing"

func TestN2xWithinGrantRegretNeverNegative(t *testing.T) {
	u := func(x any) float64 { return x.(float64) }
	all := func(any) bool { return true }
	r, adm := ixWithinGrantRegret(IntentRegretCase{Feasible: []any{1.0}, Chosen: 2.0, Admits: all, Utility: u})
	if !adm || r != 0 {
		t.Fatalf("a chosen option above every feasible one has no regret: %v %v", r, adm)
	}
}

func TestN2xRegretReportSingleAdmittedCaseMean(t *testing.T) {
	u := func(x any) float64 { return x.(float64) }
	all := func(any) bool { return true }
	rep := IntentRegretReport([]IntentRegretCase{{Feasible: []any{1.0, 3.0}, Chosen: 1.0, Admits: all, Utility: u}}, 1)
	if rep["mean"] != 2.0 || rep["admitted"] != 1.0 || rep["max"] != 2.0 || rep["positive"] != 1.0 {
		t.Fatalf("%v", rep)
	}
}
