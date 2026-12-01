package pca

import "testing"

func TestP7xLedgerEntryBoundsAndOpenings(t *testing.T) {
	l := NewTransparencyLedger("pr")
	if _, err := l.AppendCommitment("c1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Append(map[string]any{"k": "v"}, "salt"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Entry(l.Size()); err == nil || err.Error() != "entry: index out of range" {
		t.Errorf("one past the end: %v", err)
	}
	if _, err := l.Entry(-1); err == nil {
		t.Error("a negative index")
	}
	shredded, err := l.Entry(0)
	if err != nil || shredded.Commit != "c1" || shredded.Opening != nil {
		t.Errorf("a shredded entry has no opening: %+v %v", shredded, err)
	}
	last, err := l.Entry(l.Size() - 1)
	if err != nil || last.Opening == nil || last.Opening.Salt != "salt" {
		t.Errorf("the last entry keeps its opening: %+v %v", last, err)
	}
	// rebuilt entries: one with and one without an opening
	re, err := TransparencyLedgerFromEntries([]LedgerEntry{{Commit: "a"}, {Commit: last.Commit, Opening: last.Opening}}, "pr")
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := re.Entry(0); e.Opening != nil {
		t.Errorf("entry 0: %+v", e)
	}
	if e, _ := re.Entry(1); e.Opening == nil || e.Opening.Salt != "salt" {
		t.Errorf("entry 1: %+v", e)
	}
	// Shred reports whether an opening was removed
	if had, err := re.Shred(0); err != nil || had {
		t.Errorf("shred of an already-shredded entry: %v %v", had, err)
	}
	if had, err := re.Shred(1); err != nil || !had {
		t.Errorf("shred of an open entry: %v %v", had, err)
	}
}
