package pca

import (
	"strings"
	"testing"
)

func TestM4xStoreFormatReportNamesAnUnknownKindUndefined(t *testing.T) {
	r := StoreSuiteReport{Adapter: "a", Status: "pass", Tests: []StoreTestReport{{Test: "t", Kind: "bogus", Status: "pass", Ops: 1, Keys: 1}}}
	if got := StoreFormatReport(r, 2); !strings.Contains(got, "[PASS] t/undefined ") {
		t.Fatalf("an unknown kind reads as undefined: %s", got)
	}
}

func TestM4xStoreReportJSONOmitsAnAbsentCounterexample(t *testing.T) {
	r := StoreSuiteReport{Adapter: "a", Status: "fail", Tests: []StoreTestReport{{Test: "t", Kind: "consume", Status: "fail", Ops: 1, Keys: 1,
		Violations: []StoreKeyResult{{Key: "k", Ops: 2, Method: "m"}}}}}
	got := StoreReportJSON(r)
	if strings.Contains(got, "counterexample") || strings.Contains(got, "minimized") {
		t.Fatalf("no counterexample, no members for it: %s", got)
	}
	r.Tests[0].Violations[0].Counterexample = []*StoreOp{}
	if got := StoreReportJSON(r); !strings.Contains(got, "\"counterexample\"") || !strings.Contains(got, "\"minimized\"") {
		t.Fatalf("a present counterexample is written: %s", got)
	}
}
