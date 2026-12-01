package pca

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"sort"
	"sync"
	"testing"
)

// p5sRec records which nodes are read and can fail exactly one of them.
type p5sRec struct {
	*ScittMemoryLogStore
	rm   sync.Mutex
	read map[[2]int64]bool
	fail *[2]int64
}

func (s *p5sRec) GetNode(l, i int64) ([]byte, bool, error) {
	s.rm.Lock()
	if s.read != nil {
		s.read[[2]int64{l, i}] = true
	}
	failing := s.fail != nil && *s.fail == [2]int64{l, i}
	s.rm.Unlock()
	if failing {
		return nil, false, errBoomP5()
	}
	return s.ScittMemoryLogStore.GetNode(l, i)
}

func errBoomP5() error { return &CodedError{Code: "boom_p5", Msg: "boom"} }

func TestP5xScittReaderEveryProofReadErrorSurfaces(t *testing.T) {
	for size := int64(1); size <= 9; size++ {
		st := &p5sRec{ScittMemoryLogStore: NewScittMemoryLogStore()}
		d := l12Dur(t, st, int(size))
		probes := map[string]func() ([][]byte, error){}
		for i := int64(0); i < size; i++ {
			i := i
			probes["inclusion"+string(rune('a'+i))] = func() ([][]byte, error) { return d.reader.inclusion(i, size) }
		}
		for m := int64(1); m <= size; m++ {
			m := m
			probes["consistency"+string(rune('a'+m))] = func() ([][]byte, error) { return d.reader.consistency(m, size) }
		}
		for name, run := range probes {
			st.read, st.fail = map[[2]int64]bool{}, nil
			if _, err := run(); err != nil {
				t.Fatalf("size %d %s: clean run failed: %v", size, name, err)
			}
			nodes := make([][2]int64, 0, len(st.read))
			for k := range st.read {
				nodes = append(nodes, k)
			}
			st.read = nil
			for _, k := range nodes {
				k := k
				st.fail = &k
				res, err := run()
				if err == nil || err.Error() != "boom" || res != nil {
					t.Errorf("size %d %s node %v failing: %v %v", size, name, k, res, err)
				}
			}
			st.fail = nil
		}
	}
}

func TestP5xScittMemoryServiceRangeErrors(t *testing.T) {
	svc := NewScittTransparencyService(l12Signer())
	l12Fill(t, svc, 2)
	for _, i := range []int64{-1, 2, 5} {
		if r, err := svc.GetReceipt(i); r != nil || err == nil || err.Error() != "getReceipt: index out of range" {
			t.Errorf("GetReceipt(%d): %v %v", i, r, err)
		}
	}
	for _, m := range []int64{-1, 0, 3} {
		if r, err := svc.ConsistencyProof(m); r != nil || err == nil || err.Error() != "consistencyProof: size out of range" {
			t.Errorf("ConsistencyProof(%d): %v %v", m, r, err)
		}
	}
	for _, m := range []int64{1, 2} {
		if r, err := svc.ConsistencyProof(m); r == nil || err != nil {
			t.Errorf("ConsistencyProof(%d): %v %v", m, r, err)
		}
	}
}

func TestP5xScittDurableRequiresAStore(t *testing.T) {
	d, err := NewScittDurableService(nil, l12Signer())
	if d != nil {
		t.Fatal("a nil store must not give a service")
	}
	l12Code(t, err, ScittErrStoreRequired)
}

func TestP5xScittDurableRootErrorReturnsEmpty(t *testing.T) {
	f := l12NewFake()
	d := l12Dur(t, f, 1)
	f.failNode = map[[2]int64]bool{{0, 0}: true}
	if s, err := d.Root(); s != "" || err == nil {
		t.Fatalf("root %q %v", s, err)
	}
}

func TestP5xScittRegisterRejectsAShortLeftSibling(t *testing.T) {
	st := NewScittMemoryLogStore()
	d := l12Dur(t, st, 3)
	st.mu.Lock()
	st.nodes[[2]int64{0, 2}] = make([]byte, 31)
	st.mu.Unlock()
	_, err := d.AppendAndReceipt(map[string]any{"n": "z"}, l12StmtOpts())
	if err == nil || err.Error() != "missing subtree hash (0, 2)" {
		t.Fatalf("got %v", err)
	}
	l12Code(t, err, ScittErrStoreCorrupt)
	if n, _ := st.Size(); n != 3 {
		t.Fatalf("size %d", n)
	}
}

func TestP5xScittFileStoreClosesTheFileWhenLoadFails(t *testing.T) {
	count := func() int {
		es, err := os.ReadDir("/dev/fd")
		if err != nil {
			t.Skip("no /dev/fd on this platform")
		}
		return len(es)
	}
	p := filepath.Join(t.TempDir(), "bad.log")
	if err := os.WriteFile(p, make([]byte, 36), 0o600); err != nil {
		t.Fatal(err)
	}
	old := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(old)
	before := count()
	for i := 0; i < 20; i++ {
		if s, err := OpenScittFileLogStore(p); s != nil || err == nil {
			t.Fatalf("a corrupt file opened: %v %v", s, err)
		}
	}
	if after := count(); after != before {
		t.Fatalf("open file descriptors %d -> %d: a failed open leaks the file", before, after)
	}
}

func TestP5xScittFileStoreRefusesARecordWhoseEntryOverrunsIt(t *testing.T) {
	payload := []byte{0, 0, 0, 1, 0, 0}
	sum := sha256.Sum256(payload)
	rec := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))
	rec = append(rec, payload...)
	rec = append(rec, sum[:]...)
	p := filepath.Join(t.TempDir(), "o.log")
	if err := os.WriteFile(p, rec, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenScittFileLogStore(p)
	if s != nil || err == nil || err.Error() != "a log record has an inconsistent length" {
		t.Fatalf("got %v %v", s, err)
	}
	l12Code(t, err, ScittErrStoreCorrupt)
}

func TestP5xScittFileStoreAppendWriteErrorIsReported(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ro.log")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := &ScittFileLogStore{f: f, nodes: map[[2]int64][]byte{}}
	ok, err := s.Append(0, []byte{1}, nil)
	if ok || err == nil {
		t.Fatalf("a failing write: %v %v", ok, err)
	}
	if n, _ := s.Size(); n != 0 {
		t.Fatalf("size %d", n)
	}
}

func TestP5xScittFileStoreEntriesReadBackWithoutReopen(t *testing.T) {
	s, err := OpenScittFileLogStore(filepath.Join(t.TempDir(), "e.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := bytes.Repeat([]byte{3}, 32)
	entries := [][]byte{{7, 8, 9}, {4, 5}}
	for i, e := range entries {
		if ok, err := s.Append(int64(i), e, []ScittStoredNode{{Level: 0, Index: int64(i), Hash: h}}); !ok || err != nil {
			t.Fatalf("append %d: %v %v", i, ok, err)
		}
	}
	for i, e := range entries {
		got, found, err := s.GetEntry(int64(i))
		if err != nil || !found || !bytes.Equal(got, e) {
			t.Fatalf("entry %d: %v %v %v", i, got, found, err)
		}
	}
}

type p5sAppendCall struct {
	n     int64
	e     []byte
	nodes []ScittStoredNode
}

type p5sProbe struct {
	*ScittMemoryLogStore
	pm    sync.Mutex
	calls []p5sAppendCall
}

func (s *p5sProbe) Append(n int64, e []byte, nodes []ScittStoredNode) (bool, error) {
	s.pm.Lock()
	s.calls = append(s.calls, p5sAppendCall{n, append([]byte(nil), e...), append([]ScittStoredNode(nil), nodes...)})
	s.pm.Unlock()
	return s.ScittMemoryLogStore.Append(n, e, nodes)
}

// p5sAcceptAll ignores the expected size, as a store with no compare-and-set would.
type p5sAcceptAll struct {
	*ScittMemoryLogStore
	am sync.Mutex
}

func (s *p5sAcceptAll) Append(_ int64, e []byte, nodes []ScittStoredNode) (bool, error) {
	s.am.Lock()
	defer s.am.Unlock()
	size, _ := s.ScittMemoryLogStore.Size()
	return s.ScittMemoryLogStore.Append(size, e, nodes)
}

func TestP5xScittCheckLogStoreProbes(t *testing.T) {
	st := &p5sProbe{ScittMemoryLogStore: NewScittMemoryLogStore()}
	if got := ScittCheckLogStore(func() (ScittLogStore, error) { return st, nil }); len(got) != 0 {
		t.Fatalf("conformant store: %v", got)
	}
	if len(st.calls) != 6 {
		t.Fatalf("%d appends", len(st.calls))
	}
	rep := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	want0 := p5sAppendCall{0, []byte{1}, []ScittStoredNode{{Level: 0, Index: 0, Hash: rep(1)}}}
	if !reflect.DeepEqual(st.calls[0], want0) {
		t.Fatalf("first append %v", st.calls[0])
	}
	want1 := p5sAppendCall{0, []byte{2}, []ScittStoredNode{{Level: 0, Index: 1, Hash: rep(2)}}}
	if !reflect.DeepEqual(st.calls[1], want1) {
		t.Fatalf("stale append %v", st.calls[1])
	}
	race := append([]p5sAppendCall(nil), st.calls[2:]...)
	sort.Slice(race, func(i, j int) bool { return race[i].e[0] < race[j].e[0] })
	for i, c := range race {
		b := byte(11 + i)
		if w := (p5sAppendCall{1, []byte{b}, []ScittStoredNode{{Level: 0, Index: 1, Hash: rep(b)}}}); !reflect.DeepEqual(c, w) {
			t.Errorf("racer %d: %v want %v", i, c, w)
		}
	}
}

func TestP5xScittCheckLogStoreMoreFaults(t *testing.T) {
	thrown := []string{"the store threw: boom"}
	cases := []struct {
		name  string
		store ScittLogStore
		want  []string
	}{
		{"size error at the start", &n1wStore{ScittMemoryLogStore: NewScittMemoryLogStore(), sizeFailOn: 1}, thrown},
		{"first append errors", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), appendErr: true}, thrown},
		{"entry error on the stale probe", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), entryErrOn: 1}, thrown},
		{"no compare-and-set", &p5sAcceptAll{ScittMemoryLogStore: NewScittMemoryLogStore()}, []string{
			"append at a stale size was accepted (no compare-and-set)",
			"a refused append changed the size",
			"a refused append left a node behind (not atomic)",
			"a refused append left an entry behind",
			"concurrent appends at the same size did not produce exactly one winner",
			"the size after a race is not 2",
		}},
	}
	for _, c := range cases {
		st := c.store
		if got := ScittCheckLogStore(func() (ScittLogStore, error) { return st, nil }); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
