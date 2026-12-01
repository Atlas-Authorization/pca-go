package pca

import "testing"

func TestN3xEntryCommitRefusesAnUndigestableAction(t *testing.T) {
	if c, err := EntryCommit("salt", map[string]any{"x": make(chan int)}); err == nil || c != "" {
		t.Fatalf("%q %v", c, err)
	}
}

func TestN3xLedgerRootOfRefusesABadCommitment(t *testing.T) {
	if r, err := LedgerRootOf([]string{""}); err == nil || r != "" {
		t.Fatalf("%q %v", r, err)
	}
}

func TestN3xLedgerAppendDrawsA16ByteSalt(t *testing.T) {
	l := NewTransparencyLedger("pr")
	a := map[string]any{"k": "v"}
	_, c1, err := l.Append(a, "")
	if err != nil {
		t.Fatal(err)
	}
	_, c2, err := l.Append(a, "")
	if err != nil {
		t.Fatal(err)
	}
	if c1 == c2 {
		t.Fatal("two empty-salt appends must draw different salts")
	}
	for i, o := range l.openings {
		if o == nil || len(o.Salt) != 22 { // 16 bytes in unpadded base64url
			t.Fatalf("opening %d salt %v", i, o)
		}
	}
}

func TestN3xWitnessHeadRefusesAnUnusableSuite(t *testing.T) {
	g, err := KeyPairFromSeed(fill(32, 9))
	if err != nil {
		t.Fatal(err)
	}
	l := NewTransparencyLedger("pr")
	if wh, err := l.WitnessHead(g, &SuiteOpts{Alg: "ml-dsa-87"}); err == nil || wh != nil {
		t.Fatalf("%v %v", wh, err)
	}
}
