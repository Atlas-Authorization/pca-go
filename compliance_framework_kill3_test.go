package pca

import (
	"testing"
	"time"
)

// Without a given clock the report is stamped with the current time.
func TestP6xFrameworkReportDefaultsToTheClock(t *testing.T) {
	before := time.Now().UnixMilli()
	r, err := ComplianceFrameworkReport(cmpFrameworkIDs[0], map[string]any{"events": []any{}}, nil, false)
	after := time.Now().UnixMilli()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := jsNum(r["generatedAt"])
	if !ok || got < float64(before) || got > float64(after) {
		t.Fatalf("generatedAt %v not in [%d, %d]", r["generatedAt"], before, after)
	}
}
