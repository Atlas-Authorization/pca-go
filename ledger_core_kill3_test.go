package pca

import "testing"

func TestM1xLedgerAppendReportsTheCommitError(t *testing.T) {
	bad := map[string]any{"x": make(chan int)}
	_, want := EntryCommit("salt", bad)
	if want == nil {
		t.Fatal("setup: the action must be undigestable")
	}
	l := NewTransparencyLedger("pr")
	i, c, err := l.Append(bad, "salt")
	if err == nil || err.Error() != want.Error() || i != 0 || c != "" {
		t.Fatalf("got %d %q %v, want the commit error %v", i, c, err, want)
	}
	if l.Size() != 0 {
		t.Fatalf("nothing is appended on a commit error: %d", l.Size())
	}
}
