package pca

import (
	"bytes"
	"testing"
)

func kill3DriftAct(params map[string]any) map[string]any {
	return map[string]any{"verb": "v", "res": "r", "params": params}
}

func TestKill3GoalDriftDefaultWindowIsOneMinute(t *testing.T) {
	m := goalNewDriftMonitor(map[string]any{}, nil)
	m.observe(kill3DriftAct(map[string]any{}), goalNum(0))
	m.observe(kill3DriftAct(map[string]any{}), goalNum(59999))
	if n := len(m.st["times"].([]any)); n != 2 {
		t.Fatalf("an action 59999 ms old left the window: %d", n)
	}
	m = goalNewDriftMonitor(map[string]any{}, nil)
	m.observe(kill3DriftAct(map[string]any{}), goalNum(0))
	m.observe(kill3DriftAct(map[string]any{}), goalNum(60000))
	if n := len(m.st["times"].([]any)); n != 1 {
		t.Fatalf("an action 60000 ms old stayed in the window: %d", n)
	}
}

func TestKill3GoalDriftNodeHexOddLength(t *testing.T) {
	if got := goalDriftNodeHex("abc"); !bytes.Equal(got, []byte{0xab}) {
		t.Fatalf("%x", got)
	}
	if got := goalDriftNodeHex("ab0g12"); !bytes.Equal(got, []byte{0xab}) {
		t.Fatalf("%x", got)
	}
}

func TestKill3GoalDriftNoKnownResourcesRecordsNoNovel(t *testing.T) {
	m := goalNewDriftMonitor(map[string]any{}, nil)
	m.observe(kill3DriftAct(map[string]any{}), goalNum(0))
	if n := len(m.st["novel"].([]any)); n != 0 {
		t.Fatalf("novel: %d", n)
	}
}

func TestKill3GoalDriftHistoryKeepsLastFifty(t *testing.T) {
	m := goalNewDriftMonitor(map[string]any{}, nil)
	for i := int64(0); i < 52; i++ {
		m.observe(kill3DriftAct(map[string]any{"x": map[string]any{"k": "q", "q": map[string]any{"n": goalNum(i)}}}), goalNum(i))
	}
	hist := m.st["seen"].(map[string]any)["x"].([]any)
	if len(hist) != 50 || goalExNum(hist[0]) != 2 || goalExNum(hist[49]) != 51 {
		t.Fatalf("history: %d %v", len(hist), hist)
	}
}

func TestKill3GoalDriftWrappersReportThrows(t *testing.T) {
	m, err := GoalNewDriftMonitor(map[string]any{}, nil)
	if err != nil || m == nil {
		t.Fatalf("%v", err)
	}
	if _, err := m.Observe(map[string]any{"verb": "v"}, goalNum(0)); err == nil {
		t.Fatal("Observe without params did not report the throw")
	}
	if _, err := GoalRestoreDriftMonitor(map[string]any{}, map[string]any{"state": map[string]any{}, "mac": 5.0}, []byte("k"), nil); err == nil {
		t.Fatal("Restore with a non-string mac did not report the throw")
	}
	if _, err := GoalGuardedDecide(map[string]any{}, map[string]any{}, m, map[string]any{"act": map[string]any{"verb": "v"}}, goalNum(0)); err == nil {
		t.Fatal("GuardedDecide without params did not report the throw")
	}
}
