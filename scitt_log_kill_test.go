package pca

import (
	"crypto/ed25519"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"testing"
)

func l12Priv() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(l12Seed) }

// l12Fake wraps the in-memory log store with the fault injections the survivors need.
type l12Fake struct {
	*ScittMemoryLogStore
	fm                      sync.Mutex
	nodeCalls, entryCalls   int
	appendCalls, raceCalls  int
	failFrom                int
	failNode, dropNode      map[[2]int64]bool
	sizeErr, negSize        bool
	appendErr, alwaysStale  bool
	entryErrOn              int
	override                []byte
	overrideOn, entryAbsent bool
	alias, leakNode, racer4 bool
}

func l12NewFake() *l12Fake { return &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore()} }

func (f *l12Fake) Size() (int64, error) {
	if f.sizeErr {
		return 0, errors.New("boom")
	}
	if f.negSize {
		return -1, nil
	}
	return f.ScittMemoryLogStore.Size()
}

func (f *l12Fake) GetEntry(i int64) ([]byte, bool, error) {
	f.fm.Lock()
	f.entryCalls++
	n := f.entryCalls
	f.fm.Unlock()
	if f.entryErrOn == n {
		return nil, false, errors.New("boom")
	}
	if i == 0 && f.overrideOn {
		return append([]byte{}, f.override...), true, nil
	}
	if i == 0 && f.entryAbsent {
		return nil, false, nil
	}
	if f.alias {
		f.ScittMemoryLogStore.mu.Lock()
		defer f.ScittMemoryLogStore.mu.Unlock()
		if i >= 0 && i < int64(len(f.entries)) {
			return f.entries[i], true, nil
		}
	}
	return f.ScittMemoryLogStore.GetEntry(i)
}

func (f *l12Fake) GetNode(l, i int64) ([]byte, bool, error) {
	f.fm.Lock()
	f.nodeCalls++
	fail := (f.failFrom > 0 && f.nodeCalls >= f.failFrom) || f.failNode[[2]int64{l, i}]
	drop := f.dropNode[[2]int64{l, i}]
	f.fm.Unlock()
	if fail {
		return nil, false, errors.New("boom")
	}
	if drop {
		return nil, false, nil
	}
	return f.ScittMemoryLogStore.GetNode(l, i)
}

func (f *l12Fake) Append(n int64, e []byte, nodes []ScittStoredNode) (bool, error) {
	f.fm.Lock()
	f.appendCalls++
	race := false
	if n == 1 {
		f.raceCalls++
		race = f.raceCalls < 4
	}
	f.fm.Unlock()
	if f.appendErr {
		return false, errors.New("boom")
	}
	if f.alwaysStale {
		return false, nil
	}
	if f.leakNode {
		if size, _ := f.ScittMemoryLogStore.Size(); size != n {
			f.ScittMemoryLogStore.mu.Lock()
			f.nodes[[2]int64{0, 1}] = make([]byte, 32)
			f.ScittMemoryLogStore.mu.Unlock()
			return false, nil
		}
	}
	if f.racer4 && race {
		return false, nil
	}
	return f.ScittMemoryLogStore.Append(n, e, nodes)
}

type l12Appender interface {
	AppendAndReceipt(payload any, stmt ScittSignStatementOpts) (*ScittAppendResult, error)
}

func l12StmtOpts() ScittSignStatementOpts {
	return ScittSignStatementOpts{Alg: ScittAlgEdDSA, Key: l12Priv(), Issuer: "https://issuer.example"}
}

func l12Fill(t *testing.T, a l12Appender, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := a.AppendAndReceipt(map[string]any{"n": strconv.Itoa(i)}, l12StmtOpts()); err != nil {
			t.Fatal(err)
		}
	}
}

func l12Signer() ScittReceiptSigner { return ScittReceiptSigner{Alg: ScittAlgEdDSA, Key: l12Priv()} }

func l12Dur(t *testing.T, f ScittLogStore, n int) *ScittDurableService {
	t.Helper()
	d, err := NewScittDurableService(f, l12Signer())
	if err != nil {
		t.Fatal(err)
	}
	l12Fill(t, d, n)
	return d
}

func l12Code(t *testing.T, err error, code string) {
	t.Helper()
	ce, ok := err.(*CodedError)
	if !ok || ce.Code != code {
		t.Fatalf("got %v, want code %s", err, code)
	}
}

func TestL12MemoryServiceFaults(t *testing.T) {
	bad := NewScittTransparencyService(ScittReceiptSigner{Alg: "none", Key: l12Priv()})
	st, err := ScittSignStatement(map[string]any{"n": "x"}, l12StmtOpts())
	if err != nil {
		t.Fatal(err)
	}
	if r, err := bad.Register(st); err == nil || r != nil {
		t.Fatalf("register with a bad signer: %v %v", r, err)
	}
	if r, err := bad.AppendAndReceipt(map[string]any{"n": "y"}, l12StmtOpts()); err == nil || r != nil {
		t.Fatalf("append with a bad signer: %v %v", r, err)
	}
	good := NewScittTransparencyService(l12Signer())
	l12Fill(t, good, 2)
	if r, err := good.GetReceipt(2); r != nil || err == nil || err.Error() != "getReceipt: index out of range" {
		t.Fatalf("index == size: %v %v", r, err)
	}
}

func TestL12DurableStoreFaults(t *testing.T) {
	f := l12NewFake()
	d, _ := NewScittDurableService(f, l12Signer())
	f.sizeErr = true
	if n, err := d.Size(); n != 0 || err == nil || err.Error() != "boom" {
		t.Fatalf("size error: %d %v", n, err)
	}
	if _, err := d.Root(); err == nil {
		t.Fatal("a size error must reach Root")
	}
	f.sizeErr, f.negSize = false, true
	if n, err := d.Size(); n != 0 {
		t.Fatalf("negative size: %d %v", n, err)
	} else {
		l12Code(t, err, ScittErrStoreCorrupt)
	}
}

func TestL12DurableReadFaults(t *testing.T) {
	f := l12NewFake()
	d := l12Dur(t, f, 3)
	f.failNode = map[[2]int64]bool{{1, 0}: true}
	if _, err := d.Root(); err == nil || err.Error() != "boom" {
		t.Fatalf("a failing left half: %v", err)
	}
	f.failNode = nil
	f7 := l12NewFake()
	d7 := l12Dur(t, f7, 7)
	f7.nodeCalls, f7.failFrom = 0, 4
	if r, err := d7.GetReceipt(5); r != nil || err == nil || err.Error() != "boom" {
		t.Fatalf("a failing sibling in the inclusion walk: %v %v", r, err)
	}
	f5 := l12NewFake()
	d5 := l12Dur(t, f5, 5)
	for _, node := range [][2]int64{{0, 2}, {1, 0}} {
		f5.failNode = map[[2]int64]bool{node: true}
		if r, err := d5.ConsistencyProof(3); r != nil || err == nil || err.Error() != "boom" {
			t.Fatalf("consistency with node %v failing: %v %v", node, r, err)
		}
	}
	f1 := l12NewFake()
	d1 := l12Dur(t, f1, 1)
	f1.failNode = map[[2]int64]bool{{0, 0}: true}
	if _, err := d1.Root(); err == nil || err.Error() != "boom" {
		t.Fatalf("a failing leaf: %v", err)
	}
	f1.failNode = nil
	f1.entryErrOn = f1.entryCalls + 1
	if e, err := d1.GetEntry(0); e != nil || err == nil || err.Error() != "boom" {
		t.Fatalf("entry error: %v %v", e, err)
	}
}

func TestL12DurableRegisterFaults(t *testing.T) {
	f := l12NewFake()
	d := l12Dur(t, f, 1)
	f.failNode = map[[2]int64]bool{{0, 0}: true}
	if r, err := d.AppendAndReceipt(map[string]any{"n": "z"}, l12StmtOpts()); r != nil || err == nil || err.Error() != "boom" {
		t.Fatalf("a failing left sibling: %v %v", r, err)
	}
	f = l12NewFake()
	d = l12Dur(t, f, 3)
	f.dropNode = map[[2]int64]bool{{0, 2}: true}
	_, err := d.AppendAndReceipt(map[string]any{"n": "z"}, l12StmtOpts())
	if err == nil || err.Error() != "missing subtree hash (0, 2)" {
		t.Fatalf("a missing left sibling: %v", err)
	}
	l12Code(t, err, ScittErrStoreCorrupt)
	f = l12NewFake()
	d = l12Dur(t, f, 0)
	f.appendErr = true
	if _, err := d.AppendAndReceipt(map[string]any{"n": "z"}, l12StmtOpts()); err == nil || err.Error() != "boom" {
		t.Fatalf("append error: %v", err)
	}
	f.appendErr, f.alwaysStale = false, true
	f.appendCalls = 0
	_, err = d.AppendAndReceipt(map[string]any{"n": "z"}, l12StmtOpts())
	l12Code(t, err, ScittErrAppendContended)
	if f.appendCalls != 16 {
		t.Fatalf("%d append attempts, want 16", f.appendCalls)
	}
}

func TestL12DurableBadReceiptSigner(t *testing.T) {
	f := l12NewFake()
	d, _ := NewScittDurableService(f, ScittReceiptSigner{Alg: "none", Key: l12Priv()})
	if r, err := d.AppendAndReceipt(map[string]any{"n": "z"}, l12StmtOpts()); r != nil || err == nil {
		t.Fatalf("append: %v %v", r, err)
	}
	if r, err := d.GetReceipt(0); r != nil || err == nil {
		t.Fatalf("get receipt: %v %v", r, err)
	}
}

func TestL12CheckLogStore(t *testing.T) {
	if got := ScittCheckLogStore(func() (ScittLogStore, error) { return NewScittMemoryLogStore(), nil }); len(got) != 0 {
		t.Fatalf("memory store: %v", got)
	}
	dir := t.TempDir()
	if got := ScittCheckLogStore(func() (ScittLogStore, error) { return OpenScittFileLogStore(filepath.Join(dir, "c.log")) }); len(got) != 0 {
		t.Fatalf("file store: %v", got)
	}
	run := func(f *l12Fake) []string {
		return ScittCheckLogStore(func() (ScittLogStore, error) { return f, nil })
	}
	const readBack, aliased = "the stored entry does not read back", "a returned entry aliases the stored one (mutable)"
	cases := []struct {
		name string
		f    *l12Fake
		want []string
	}{
		{"conformant", l12NewFake(), []string{}},
		{"leaves a node", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), leakNode: true}, []string{"a refused append left a node behind (not atomic)"}},
		{"node read error", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), failNode: map[[2]int64]bool{{0, 1}: true}}, []string{"the store threw: boom"}},
		{"second read error", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), entryErrOn: 3}, []string{"the store threw: boom"}},
		{"two byte entry", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), override: []byte{1, 1}, overrideOn: true}, []string{readBack}},
		{"wrong byte", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), override: []byte{2}, overrideOn: true}, []string{readBack, aliased}},
		{"empty entry", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), override: []byte{}, overrideOn: true}, []string{readBack, aliased}},
		{"absent entry", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), entryAbsent: true}, []string{readBack, aliased}},
		{"aliasing", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), alias: true}, []string{aliased}},
		{"fourth racer wins", &l12Fake{ScittMemoryLogStore: NewScittMemoryLogStore(), racer4: true}, []string{}},
	}
	for _, c := range cases {
		if got := run(c.f); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestL12FileStoreOpenAndRestart(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenScittFileLogStore(filepath.Join(dir, "no", "x.log"))
	if st != nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing directory: %v %v", st, err)
	}
	p := filepath.Join(dir, "l.log")
	s1, err := OpenScittFileLogStore(p)
	if err != nil {
		t.Fatal(err)
	}
	d1 := l12Dur(t, s1, 3)
	root, _ := d1.Root()
	s1.Close()
	s2, err := OpenScittFileLogStore(p)
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := NewScittDurableService(s2, l12Signer())
	if r, err := d2.Root(); err != nil || r != root {
		t.Fatalf("root after reopen: %q %v", r, err)
	}
	l12Fill(t, d2, 1)
	root, _ = d2.Root()
	s2.Close()
	s3, err := OpenScittFileLogStore(p)
	if err != nil {
		t.Fatal(err)
	}
	d3, _ := NewScittDurableService(s3, l12Signer())
	if n, err := d3.Size(); err != nil || n != 4 {
		t.Fatalf("size after a second reopen: %d %v", n, err)
	}
	if r, err := d3.Root(); err != nil || r != root {
		t.Fatalf("root after a second reopen: %q %v", r, err)
	}
	s3.Close()
}

func TestL12FileStoreTornTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.log")
	s1, _ := OpenScittFileLogStore(p)
	l12Fill(t, l12Dur(t, s1, 0), 2)
	s1.Close()
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte{1, 2, 3})
	f.Close()
	s2, err := OpenScittFileLogStore(p)
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := NewScittDurableService(s2, l12Signer())
	if n, _ := d2.Size(); n != 2 {
		t.Fatalf("torn tail not discarded: %d", n)
	}
	l12Fill(t, d2, 1)
	s2.Close()
	s3, err := OpenScittFileLogStore(p)
	if err != nil {
		t.Fatalf("append after a discarded tail corrupted the log: %v", err)
	}
	if n, _ := s3.Size(); n != 3 {
		t.Fatalf("size %d", n)
	}
	s3.Close()
}

func TestL12FileStoreCorruptRecords(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.log")
	if err := os.WriteFile(p, make([]byte, 36), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenScittFileLogStore(p)
	if s != nil || err == nil || err.Error() != "the log file is corrupt at offset 0" {
		t.Fatalf("a complete record with a short length: %v %v", s, err)
	}
	f, _ := os.Create(filepath.Join(t.TempDir(), "closed.log"))
	f.Close()
	if err := (&ScittFileLogStore{f: f, nodes: map[[2]int64][]byte{}}).load(); err == nil {
		t.Fatal("a failing stat must be reported")
	}
}

func TestL12FileStoreAppendBounds(t *testing.T) {
	s, err := OpenScittFileLogStore(filepath.Join(t.TempDir(), "b.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	nodes := make([]ScittStoredNode, 65536)
	for i := range nodes {
		nodes[i] = ScittStoredNode{Level: 0, Index: int64(i), Hash: make([]byte, 32)}
	}
	ok, err := s.Append(0, []byte{1}, nodes)
	if ok {
		t.Fatal("65536 nodes must be refused")
	}
	l12Code(t, err, ScittErrStoreCorrupt)
}
