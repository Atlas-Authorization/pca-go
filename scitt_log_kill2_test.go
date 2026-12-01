package pca

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// n1wStore wraps the in-memory log store with the faults the store-contract check must notice.
type n1wStore struct {
	*ScittMemoryLogStore
	sizeCalls, sizeFailOn int
	refuseButWrite        bool
	failAt, nodeCalls     int
}

func (s *n1wStore) Size() (int64, error) {
	s.sizeCalls++
	if s.sizeCalls == s.sizeFailOn {
		return 0, errors.New("boom")
	}
	return s.ScittMemoryLogStore.Size()
}

func (s *n1wStore) GetNode(l, i int64) ([]byte, bool, error) {
	s.nodeCalls++
	if s.nodeCalls == s.failAt {
		return nil, false, errors.New("boom")
	}
	return s.ScittMemoryLogStore.GetNode(l, i)
}

func (s *n1wStore) Append(n int64, e []byte, nodes []ScittStoredNode) (bool, error) {
	if s.refuseButWrite {
		if size, _ := s.ScittMemoryLogStore.Size(); n == 0 && size == 1 {
			s.ScittMemoryLogStore.Append(size, e, nodes)
			return false, nil
		}
	}
	return s.ScittMemoryLogStore.Append(n, e, nodes)
}

func TestN1wSnapshotReleasesTheLock(t *testing.T) {
	svc := NewScittTransparencyService(l12Signer())
	l12Fill(t, svc, 2)
	if got := svc.Snapshot(); len(got) != 2 {
		t.Fatalf("snapshot: %v", got)
	}
	done := make(chan int64, 1)
	go func() { done <- svc.Size() }()
	select {
	case n := <-done:
		if n != 2 {
			t.Fatalf("size %d", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Snapshot left the service locked")
	}
}

func TestN1wAppendSigningErrorSurfaces(t *testing.T) {
	opts := l12StmtOpts()
	opts.Alg = "none"
	payload := map[string]any{"n": "x"}
	_, want := ScittSignStatement(payload, opts)
	if want == nil {
		t.Fatal("an unknown algorithm must not sign")
	}
	svc := NewScittTransparencyService(l12Signer())
	if r, err := svc.AppendAndReceipt(payload, opts); r != nil || err == nil || err.Error() != want.Error() {
		t.Fatalf("memory service: %v %v", r, err)
	}
	d, _ := NewScittDurableService(NewScittMemoryLogStore(), l12Signer())
	if r, err := d.AppendAndReceipt(payload, opts); r != nil || err == nil || err.Error() != want.Error() {
		t.Fatalf("durable service: %v %v", r, err)
	}
}

func TestN1wConsistencyOldRootReadError(t *testing.T) {
	o := &n1wStore{ScittMemoryLogStore: NewScittMemoryLogStore()}
	d := l12Dur(t, o, 5)
	o.nodeCalls = 0
	if _, err := d.reader.consistency(3, 5); err != nil {
		t.Fatal(err)
	}
	o.nodeCalls, o.failAt = 0, o.nodeCalls+1
	if r, err := d.ConsistencyProof(3); r != nil || err == nil || err.Error() != "boom" {
		t.Fatalf("the old root read failing once: %v %v", r, err)
	}
}

func TestN1wGetEntryMissingIsCorrupt(t *testing.T) {
	f := l12NewFake()
	d := l12Dur(t, f, 1)
	f.entryAbsent = true
	e, err := d.GetEntry(0)
	if e != nil || err == nil || err.Error() != "entry 0 is missing" {
		t.Fatalf("%v %v", e, err)
	}
	l12Code(t, err, ScittErrStoreCorrupt)
}

func TestN1wFileStoreShortRecordIsCorrupt(t *testing.T) {
	payload := []byte{0, 0, 0, 1, 0xAA, 0xBB} // an entry of 1 byte leaves room for 1 byte, not the 2-byte node count
	sum := sha256.Sum256(payload)
	rec := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))
	rec = append(append(rec, payload...), sum[:]...)
	p := filepath.Join(t.TempDir(), "s.log")
	if err := os.WriteFile(p, rec, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenScittFileLogStore(p)
	if s != nil || err == nil || err.Error() != "a log record has an inconsistent length" {
		t.Fatalf("%v %v", s, err)
	}
	l12Code(t, err, ScittErrStoreCorrupt)
}

func n1wClosedFileStore(t *testing.T) *ScittFileLogStore {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "closed.log"))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	return &ScittFileLogStore{f: f, nodes: map[[2]int64][]byte{}}
}

func TestN1wFileStoreIOErrorsAreReported(t *testing.T) {
	if err := n1wClosedFileStore(t).discardTail(5, true); err == nil {
		t.Fatal("a failing truncate must be reported")
	}
	ok, err := n1wClosedFileStore(t).Append(0, []byte{1}, nil)
	if ok || err == nil {
		t.Fatalf("a failing write: %v %v", ok, err)
	}
}

func TestN1wFileStoreSyncErrorIsReported(t *testing.T) {
	f, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		t.Skip("no /dev/null")
	}
	defer f.Close()
	if f.Sync() == nil {
		t.Skip("fsync of /dev/null succeeds on this platform")
	}
	if _, err := f.WriteAt([]byte{0}, 0); err != nil {
		t.Skip("/dev/null is not writable at an offset here")
	}
	ok, err := (&ScittFileLogStore{f: f, nodes: map[[2]int64][]byte{}}).Append(0, []byte{1}, nil)
	if ok || err == nil {
		t.Fatalf("a failing sync: %v %v", ok, err)
	}
}

func TestN1wFileStoreNodeBounds(t *testing.T) {
	open := func() *ScittFileLogStore {
		s, err := OpenScittFileLogStore(filepath.Join(t.TempDir(), "n.log"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	full := make([]ScittStoredNode, 65535)
	for i := range full {
		full[i] = ScittStoredNode{Level: 0, Index: int64(i), Hash: make([]byte, 32)}
	}
	if ok, err := open().Append(0, []byte{1}, full); !ok || err != nil {
		t.Fatalf("65535 nodes fit the 16-bit count: %v %v", ok, err)
	}
	h := make([]byte, 32)
	for name, n := range map[string]ScittStoredNode{
		"negative level": {Level: -1, Index: 0, Hash: h},
		"level 256":      {Level: 256, Index: 0, Hash: h},
		"negative index": {Level: 0, Index: -1, Hash: h},
		"index 2^32":     {Level: 0, Index: 1 << 32, Hash: h},
		"short hash":     {Level: 0, Index: 0, Hash: make([]byte, 31)},
		"long hash":      {Level: 0, Index: 0, Hash: make([]byte, 33)},
	} {
		s := open()
		ok, err := s.Append(0, []byte{1}, []ScittStoredNode{n})
		if ok {
			t.Errorf("%s: accepted", name)
		}
		if ce, isCoded := err.(*CodedError); !isCoded || ce.Code != ScittErrStoreCorrupt {
			t.Errorf("%s: %v", name, err)
		}
		if size, _ := s.Size(); size != 0 {
			t.Errorf("%s: size %d", name, size)
		}
	}
}

func TestN1wCheckLogStoreFaults(t *testing.T) {
	prefilled := NewScittMemoryLogStore()
	if ok, err := prefilled.Append(0, []byte{1}, []ScittStoredNode{{Level: 0, Index: 0, Hash: make([]byte, 32)}}); !ok || err != nil {
		t.Fatalf("prefill: %v %v", ok, err)
	}
	cases := []struct {
		name  string
		store ScittLogStore
		want  []string
	}{
		{"not empty", prefilled, []string{"a new store is not empty", "append at the right size was refused"}},
		{"always stale", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), alwaysStale: true}, []string{
			"append at the right size was refused",
			"a refused append changed the size",
			"the stored entry does not read back",
			"a returned entry aliases the stored one (mutable)",
			"concurrent appends at the same size did not produce exactly one winner",
			"the size after a race is not 2",
		}},
		{"size error after the refused append", &n1wStore{ScittMemoryLogStore: NewScittMemoryLogStore(), sizeFailOn: 2}, []string{"the store threw: boom"}},
		{"size error after the race", &n1wStore{ScittMemoryLogStore: NewScittMemoryLogStore(), sizeFailOn: 3}, []string{"the store threw: boom"}},
		{"entry error on the first read", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), entryErrOn: 2}, []string{"the store threw: boom"}},
		{"refused append that writes", &n1wStore{ScittMemoryLogStore: NewScittMemoryLogStore(), refuseButWrite: true}, []string{
			"a refused append changed the size",
			"a refused append left a node behind (not atomic)",
			"a refused append left an entry behind",
			"concurrent appends at the same size did not produce exactly one winner",
		}},
	}
	for _, c := range cases {
		st := c.store
		if got := ScittCheckLogStore(func() (ScittLogStore, error) { return st, nil }); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
