package pca

import (
	"bytes"
	"testing"
)

func TestLedgerCoreKillRefusalsAndBounds(t *testing.T) {
	if _, err := TransparencyLedgerFromEntries([]LedgerEntry{{Commit: ""}}, "pr"); err == nil {
		t.Error("an empty commitment was rebuilt into a log")
	}
	l := NewTransparencyLedger("pr")
	if i, err := l.AppendCommitment(""); err == nil || i != 0 {
		t.Errorf("empty commitment: %d %v", i, err)
	}
	for _, c := range []string{"a", "b", "c"} {
		if _, err := l.AppendCommitment(c); err != nil {
			t.Fatal(err)
		}
	}
	// Shred: the last index is valid, one past it is not
	if _, err := l.Shred(l.Size()); err == nil {
		t.Error("shred one past the end")
	}
	if _, err := l.Shred(-1); err == nil {
		t.Error("shred of a negative index")
	}
	if _, err := l.Shred(l.Size() - 1); err != nil {
		t.Errorf("shred of the last entry: %v", err)
	}
	// only a negative newSize means the current size: 0 is a real size, smaller than oldSize here
	if _, err := l.ConsistencyProof(1, 0); err == nil {
		t.Error("a proof to size 0 from size 1 was produced")
	}
	if _, err := l.ConsistencyProof(1, -1); err != nil {
		t.Errorf("a proof to the current size: %v", err)
	}
}

func TestLedgerCoreKillEquivocationNeedsTwoGenuineMatchingHeads(t *testing.T) {
	g, err := KeyPairFromSeed(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	mk := func(inst, principal string, size float64, root string) map[string]any {
		s, err := SignTreeHead(g, map[string]any{"instance_id": inst, "principal": principal, "size": jsNumber(size), "root": root, "prev_root": "p", "timestamp": jsNumber(5)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a := mk("i", "pr", 1, "r1")
	if !DetectTreeHeadEquivocation(a, mk("i", "pr", 1, "r2"), g.Public) {
		t.Fatal("a genuine split view was missed")
	}
	cases := map[string]map[string]any{
		"other instance":  mk("j", "pr", 1, "r2"),
		"other principal": mk("i", "other", 1, "r2"),
		"other size":      mk("i", "pr", 2, "r2"),
		"same root":       mk("i", "pr", 1, "r1"),
	}
	for name, b := range cases {
		if DetectTreeHeadEquivocation(a, b, g.Public) {
			t.Errorf("%s counted as equivocation", name)
		}
	}
	good := mk("i", "pr", 1, "r2")
	forged := mk("i", "pr", 1, "r3")
	forged["sig"] = a["sig"]
	if DetectTreeHeadEquivocation(a, forged, g.Public) || DetectTreeHeadEquivocation(forged, good, g.Public) {
		t.Error("a forged head counted")
	}
	if DetectTreeHeadEquivocation(a, "junk", g.Public) || DetectTreeHeadEquivocation("junk", good, g.Public) || DetectTreeHeadEquivocation(nil, nil, g.Public) {
		t.Error("a non-head counted")
	}
	if DetectTreeHeadEquivocation(a, good, "someone-else") {
		t.Error("heads of another guardian counted")
	}
}
