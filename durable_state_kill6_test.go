//go:build unix

package pca

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestK16xFenceListEntryNeedsANonNegativeSeq(t *testing.T) {
	d := t.TempDir()
	body := func(seq int) string {
		return fmt.Sprintf(`{"v":1,"fences":[{"gen":2,"seq":%d,"h":%q}]}`, seq, dsGenesis)
	}
	n1tWrite(t, filepath.Join(d, "state.fence"), body(-1))
	if _, err := ReadDurableFences(d); n1tCode(err) != DurableCorrupt {
		t.Errorf("a negative seq: %v", err)
	}
	n1tWrite(t, filepath.Join(d, "state.fence"), body(0))
	fs, err := ReadDurableFences(d)
	if err != nil || len(fs) != 1 || fs[0].Gen != 2 || fs[0].Seq != 0 || fs[0].H != dsGenesis {
		t.Errorf("a valid list entry is returned: %+v %v", fs, err)
	}
}

func TestK16xJournalTailNeedsASeqAndAHash(t *testing.T) {
	d := t.TempDir()
	good := strings.Repeat("ab", 32)
	for line, want := range map[string]struct {
		seq int64
		h   string
	}{
		fmt.Sprintf(`{"seq":3,"h":%q}`, good):  {3, good},
		`{"seq":3,"h":"zz"}`:                   {0, dsGenesis},
		fmt.Sprintf(`{"seq":0,"h":%q}`, good):  {0, dsGenesis},
		`{"seq":3}`:                            {0, dsGenesis},
		fmt.Sprintf(`{"seq":"3","h":%q}`, good): {0, dsGenesis},
	} {
		n1tWrite(t, filepath.Join(d, "state.journal"), "ignored\n"+line+"\n")
		if seq, h := dsJournalTail(d); seq != want.seq || h != want.h {
			t.Errorf("%s: (%d,%q) want (%d,%q)", line, seq, h, want.seq, want.h)
		}
	}
}

func TestK16xOpenDefaults(t *testing.T) {
	s := n1tOpen(t, t.TempDir(), func(o *DurableStateOptions) { o.LockTimeoutMs = 0 })
	if s.lockTimeout != 10_000 || s.compactEvery != 256 {
		t.Errorf("defaults: lock timeout %d, compact every %d", s.lockTimeout, s.compactEvery)
	}
	for in, want := range map[int]int{1: 2, 2: 2, 3: 3} {
		if got := n1tOpen(t, t.TempDir(), func(o *DurableStateOptions) { o.CompactEvery = in }).compactEvery; got != want {
			t.Errorf("CompactEvery %d gives %d, want %d", in, got, want)
		}
	}
}

func TestK16xOpenObservesTheJournalAndWritesAMissingHead(t *testing.T) {
	d := t.TempDir()
	s1 := n1tOpen(t, d, nil)
	if err := s1.Set("k", "a"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(d, "state.head")); err != nil {
		t.Fatal(err)
	}
	s2 := n1tOpen(t, d, nil)
	if _, err := os.Stat(filepath.Join(d, "state.head")); err != nil {
		t.Errorf("opening over a one record journal with no head writes the head: %v", err)
	}
	if p := s2.Position(); p.Seq != 1 || p.Hash != s1.Position().Hash || p.Hash == dsGenesis {
		t.Errorf("open observes the journal tail: %+v want %+v", p, s1.Position())
	}
}

func TestK16xKeysObservesTheJournalTail(t *testing.T) {
	d := t.TempDir()
	s1 := n1tOpen(t, d, nil)
	s2 := n1tOpen(t, d, nil)
	for _, v := range []string{"a", "b"} {
		if err := s1.Set("k", v); err != nil {
			t.Fatal(err)
		}
	}
	if p := s2.Position(); p.Seq != 0 {
		t.Fatalf("precondition: %+v", p)
	}
	if keys, err := s2.Keys(); err != nil || len(keys) != 1 {
		t.Fatalf("%v %v", keys, err)
	}
	if p := s2.Position(); p.Seq != 2 || p.Hash != s1.Position().Hash {
		t.Errorf("Keys observes the tail: %+v want %+v", p, s1.Position())
	}
}

func TestK16xLockFileNamesItsPidNamespace(t *testing.T) {
	ns := dsMyNs()
	if ns == "" {
		t.Skip("no /proc/self/ns/pid on this platform")
	}
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	var body string
	if _, _, err := s.Update("k", func(any, bool) (any, bool) {
		b, err := os.ReadFile(s.lockFile(uint64(s.myGen)))
		if err != nil {
			t.Error(err)
		}
		body = string(b)
		return nil, false
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `"ns":`+dsJS(ns)) {
		t.Errorf("the held lock records the namespace: %s", body)
	}
}

func TestK16xAStaleHeadAtTheSameGenerationAsTheCutIsCorrupt(t *testing.T) {
	d := t.TempDir()
	recs := n1tChain(1, 3, 3)
	n1tJournal(t, d, recs)
	n1tHead(t, d, 1, recs[0].h, 2)
	n1tFence(t, d, "state.fence.2-aa", 2, 1, recs[0].h)
	if err := n1tOpenErr(d); n1tCode(err) != DurableCorrupt || !strings.Contains(err.Error(), "more than one record ahead") {
		t.Fatalf("got %v", err)
	}
}

func TestK16xUpdateOverACorruptJournalFailsClosed(t *testing.T) {
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	n1tWrite(t, filepath.Join(d, "state.journal"), "garbage\n")
	called := false
	v, ok, err := s.Update("k", func(any, bool) (any, bool) { called = true; return 1, true })
	if n1tCode(err) != DurableCorrupt || called || ok || v != nil {
		t.Fatalf("%v %v %v called=%v", v, ok, err, called)
	}
}

func TestK16xASupersededLockFailsTheCommitAsLockLost(t *testing.T) {
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	_, _, err := s.Update("k", func(any, bool) (any, bool) {
		n1tWrite(t, filepath.Join(d, fmt.Sprintf("state.lock.%d", s.myGen+1)), `{"st":"held","pid":1,"host":"another-host","nonce":"x"}`)
		return "v", true
	})
	if n1tCode(err) != DurableLockLost {
		t.Fatalf("got %v", err)
	}
}
