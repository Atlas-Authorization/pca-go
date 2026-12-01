package pca

import (
	"math"
	"strings"
	"testing"
)

// Only finite numbers are numbers: both infinities are refused.
func TestK14xEvIsNumRefusesBothInfinities(t *testing.T) {
	for _, f := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		if evIsNum(f) {
			t.Errorf("%v is not a finite number", f)
		}
	}
	if !evIsNum(1.5) || !evIsNum(0.0) {
		t.Error("finite numbers are numbers")
	}
}

// A verifier that panics is a failing finding that names the panic, not a crash.
func TestK14xEvCheckPanicBecomesFailingFinding(t *testing.T) {
	f := &evFindings{}
	port := EvidencePort(func(artifact, bundle any) map[string]any { panic("boom") })
	f.check("delta.signature", port, nil, nil, nil, []string{"r"}, "x")
	if len(f.list) != 1 || f.list[0]["status"] != "fail" || !strings.Contains(f.list[0]["text"].(string), "verifier threw: boom") {
		t.Fatalf("got %v", f.list)
	}
}

// Findings whose sort keys are equal keep the order they were added in.
func TestK14xEvFinishKeepsEqualKeyedFindingsInOrder(t *testing.T) {
	f := &evFindings{}
	f.add("delta.signature", "pass", []string{"a,b"}, nil)
	f.add("delta.signature", "pass", []string{"a", "b"}, nil)
	rep := evFinish(f, "d", evEmptySummary())
	fs, _ := rep["findings"].([]any)
	if len(fs) != 2 {
		t.Fatalf("findings: %v", fs)
	}
	if first, _ := fs[0].(map[string]any)["refs"].([]any); len(first) != 1 || first[0] != "a,b" {
		t.Fatalf("the first-added finding stays first: %v", fs)
	}
}

// A non-string value is in no list, even a list that holds the empty string.
func TestK14xEvContainsNonStringIsNeverContained(t *testing.T) {
	if evContains([]string{""}, 5) || evContains([]string{""}, nil) {
		t.Fatal("a non-string is not the empty string")
	}
	if !evContains([]string{"a", ""}, "") || evContains([]string{"a"}, "b") {
		t.Fatal("strings are matched exactly")
	}
}

// evEqN is JavaScript strict equality with null equal only to null.
func TestK14xEvEqN(t *testing.T) {
	if !evEqN(nil, nil) || evEqN(nil, "a") || evEqN("a", nil) {
		t.Error("null equals only null")
	}
	if !evEqN("a", "a") || evEqN("a", "b") {
		t.Error("non-null values compare strictly")
	}
}

// A revocation epoch exactly as old as max_age_s allows is not too old (the limit is max_age_s seconds, not a millisecond less).
func TestK14xEvRevocationMaxAgeBoundary(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	evM(evM(b["session_root"])["revocation"])["max_age_s"] = jsNumber(0.5)
	if got := evkStat(VerifyEvidenceBundle(b, tr), "revocation.epoch"); got != "pass" {
		t.Fatalf("an epoch 500 ms old is within max_age_s 0.5: %q", got)
	}
}
