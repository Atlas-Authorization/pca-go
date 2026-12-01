package pca

import "testing"

// A value that is not a list of labels is an error, not the empty lineage.
func TestP2xJoinTaintLabelsNonListErrors(t *testing.T) {
	if _, err := JoinTaintLabels("x"); err == nil || err.Error() != "labels.reduce is not a function" {
		t.Fatalf("got %v", err)
	}
	if _, err := JoinTaintLabels(nil); err == nil {
		t.Fatal("nil is not a list")
	}
}
