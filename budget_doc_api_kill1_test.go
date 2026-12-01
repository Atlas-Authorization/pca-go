package pca

import (
	"os"
	"path/filepath"
	"testing"
)

func TestP2xOpenDurableBudgetLedger(t *testing.T) {
	dir := t.TempDir()
	led, err := OpenDurableBudgetLedger(filepath.Join(dir, "ok"), 1000)
	if err != nil || led == nil {
		t.Fatalf("a fresh directory opens: %v", err)
	}
	file := filepath.Join(dir, "plain")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	led, err = OpenDurableBudgetLedger(filepath.Join(file, "sub"), 1000)
	if err == nil || led != nil {
		t.Fatalf("a path under a regular file must fail: %v %v", led, err)
	}
}
