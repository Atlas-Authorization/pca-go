package pca

import (
	"strings"
	"testing"
)

func detKillCtx(t *testing.T) DetectorAdapterContext {
	t.Helper()
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return DetectorAdapterContext{Detector: "gw", Version: "1", Content: "hello", Key: kp, Now: 1700000000000}
}

func TestDetectorKillCategoryIdLength(t *testing.T) {
	if got := DetectorCategoryID(strings.Repeat("a", 100)); got != strings.Repeat("a", 64) {
		t.Errorf("a long category is cut to 64: %q", got)
	}
	if got := DetectorCategoryID(strings.Repeat("a", 64)); got != strings.Repeat("a", 64) {
		t.Errorf("64 stays: %q", got)
	}
	if got := DetectorCategoryID("SQL Injection"); got != "sql_injection" {
		t.Errorf("short: %q", got)
	}
	if got := DetectorCategoryID(7); got != "other" {
		t.Errorf("non-string: %q", got)
	}
}

func TestDetectorKillReceiptListsCategoriesOnlyWhenSuspicious(t *testing.T) {
	ctx := detKillCtx(t)
	clean, err := detectorReceipt(ctx, false, []string{"leftover"})
	if err != nil {
		t.Fatal(err)
	}
	if cats, _ := clean["categories"].([]any); len(cats) != 0 || clean["verdict"] != "no_finding" {
		t.Errorf("clean: %v", clean)
	}
	bad, err := detectorReceipt(ctx, true, []string{"b", "a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	cats, _ := bad["categories"].([]any)
	if len(cats) != 2 || cats[0] != "a" || cats[1] != "b" || bad["verdict"] != "suspicious" {
		t.Errorf("suspicious: %v", bad)
	}
}
